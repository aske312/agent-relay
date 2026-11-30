"""Exercise the real Agent API and sockets used by PRO's Relay switch."""
import asyncio
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import socket
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'protocol-images/relay-agent'))
spec = importlib.util.spec_from_file_location('activation_runtime', ROOT / 'protocol-images/relay-agent/agent.py')
relay = importlib.util.module_from_spec(spec)
spec.loader.exec_module(relay)


class ActivationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.headers = {'authorization': 'Bearer ' + 's'*48}
        (self.root/'config.json').write_text(json.dumps({'public_ip': '8.8.8.8', 'token_sha256': hashlib.sha256(('s'*48).encode()).hexdigest()}))
        (self.root/'controller.json').write_text(json.dumps({'schema': 1, 'origin_ip': '1.1.1.1'}))
        self.agent = relay.Agent(self.root, self.root, '127.0.0.1')
        self.agents = [self.agent]
        self.clients = []
        async def echo(reader, writer):
            try:
                while data := await reader.read(65536):
                    writer.write(data)
                    await writer.drain()
            except OSError:
                pass
            finally:
                writer.close()
        self.origin = await asyncio.start_server(echo, '127.0.0.1', 0)
        self.target_port = self.origin.sockets[0].getsockname()[1]
        original = relay.RelayRoute.connect_upstream
        async def local_upstream(route):
            if route.config['target_ip'] == '1.1.1.1':
                return await asyncio.open_connection('127.0.0.1', route.config['target_port'])
            return await original(route)
        self.patch = patch.object(relay.RelayRoute, 'connect_upstream', local_upstream)
        self.patch.start()

    async def asyncTearDown(self):
        for writer in self.clients:
            writer.close()
        for agent in self.agents:
            for route in agent.routes.values():
                await route.close()
            await agent.private_transport.close()
        self.origin.close()
        await self.origin.wait_closed()
        self.patch.stop()
        self.temp.cleanup()

    async def request(self, method, path, body=None, revision=None, agent=None):
        agent = agent or self.agent
        headers = dict(self.headers)
        if revision is not None:
            headers['if-match'] = str(revision)
        return await agent.dispatch(method, path, headers, body, peer='1.1.1.1')

    async def add_route(self, transport='tcp', identity='fixture'):
        for port in range(relay.PORT_MIN, relay.PORT_MAX+1):
            with socket.socket(type=socket.SOCK_STREAM if transport=='tcp' else socket.SOCK_DGRAM) as probe:
                try:
                    probe.bind(('127.0.0.1', port))
                except OSError:
                    continue
                break
        result = await self.request('PUT', '/v1/routes/'+identity, {'transport': transport, 'listen_port': port,
                                    'target_ip': '1.1.1.1', 'target_port': self.target_port}, self.agent.revision)
        return result['item']

    async def switch(self, enabled, identity='a'*32, agent=None):
        agent = agent or self.agent
        return await self.request('PUT', '/v1/activation/'+identity, {'enabled': enabled}, agent.revision, agent)

    async def test_capability_disable_closes_live_tcp_and_udp_and_enable_restores_same_routes(self):
        self.assertIn('activation-v1', (await self.request('GET', '/v1/status'))['capabilities'])
        tcp = await self.add_route()
        udp = await self.add_route('udp', 'datagram')
        reader, writer = await asyncio.open_connection('127.0.0.1', tcp['listen_port'])
        self.clients.append(writer)
        writer.write(b'fixture'); await writer.drain()
        self.assertEqual(await asyncio.wait_for(reader.readexactly(7), 2), b'fixture')
        before = copy.deepcopy(self.agent.configs())
        result = await self.switch(False)
        self.assertEqual((result['state'], result['enabled'], result['observed_enabled']), ('applied', False, False))
        self.assertEqual(await asyncio.wait_for(reader.read(), 2), b'')
        self.assertEqual((self.agent.session_budget.used, self.agent.session_budget.memory_used), (0, 0))
        with self.assertRaises(OSError):
            await asyncio.open_connection('127.0.0.1', tcp['listen_port'])
        with socket.socket(type=socket.SOCK_DGRAM) as sock:
            sock.bind(('127.0.0.1', udp['listen_port']))
        self.assertFalse((await self.request('GET', '/v1/status'))['enabled'])
        self.assertTrue(all(r['state']=='disabled' and r['sessions']==0 for r in (await self.request('GET', '/v1/routes'))['items']))
        self.assertEqual(self.agent.configs(), before)
        result = await self.switch(True, 'b'*32)
        self.assertEqual((result['state'], result['observed_enabled']), ('applied', True))
        self.assertEqual(self.agent.configs(), before)
        reader, writer = await asyncio.open_connection('127.0.0.1', tcp['listen_port'])
        self.clients.append(writer)
        writer.write(b'restored'); await writer.drain()
        self.assertEqual(await asyncio.wait_for(reader.readexactly(8), 2), b'restored')

    async def test_disabled_state_and_exact_receipt_survive_restart_and_update(self):
        route = await self.add_route()
        result = await self.switch(False)
        stored = (self.root/'routes.json').read_bytes()
        restarted = relay.Agent(self.root, self.root, '127.0.0.1'); self.agents.append(restarted)
        await restarted.restore(); await restarted.private_transport.restore()
        self.assertEqual((self.root/'routes.json').read_bytes(), stored)
        self.assertFalse((await self.request('GET', '/v1/status', agent=restarted))['enabled'])
        self.assertEqual(await self.request('GET', '/v1/activation/'+'a'*32, agent=restarted), result)
        with self.assertRaises(OSError):
            await asyncio.open_connection('127.0.0.1', route['listen_port'])
        await self.switch(True, 'c'*32, restarted)
        self.assertTrue((await self.request('GET', '/v1/status', agent=restarted))['enabled'])

    async def test_exact_operation_is_idempotent_but_stale_or_changed_commands_are_rejected(self):
        await self.add_route()
        revision = self.agent.revision
        result = await self.switch(False)
        saved = (self.root/'routes.json').read_bytes()
        repeated = await self.request('PUT', '/v1/activation/'+'a'*32, {'enabled': False}, revision)
        self.assertEqual(repeated, result)
        self.assertEqual((self.root/'routes.json').read_bytes(), saved)
        for identity, body, rev, status in [('a'*32, {'enabled': True}, revision, 409),
                                           ('b'*32, {'enabled': True}, revision, 409),
                                           ('c'*32, {'enabled': 'false'}, self.agent.revision, 422),
                                           ('d'*32, {'enabled': False}, None, 428)]:
            with self.assertRaises(relay.RelayError) as raised:
                await self.request('PUT', '/v1/activation/'+identity, body, rev)
            self.assertEqual(raised.exception.status, status)
        self.assertEqual((self.root/'routes.json').read_bytes(), saved)

    async def test_failed_enable_closes_partially_restored_listeners_and_stays_disabled(self):
        route = await self.add_route()
        await self.add_route('tcp', 'second')
        await self.switch(False)
        saved = copy.deepcopy(self.agent.configs())
        with socket.socket() as occupied:
            occupied.bind(('127.0.0.1', saved[1]['listen_port'])); occupied.listen()
            result = await self.switch(True, 'b'*32)
        self.assertEqual((result['state'], result['observed_enabled']), ('failed', False))
        self.assertFalse(self.agent.enabled)
        with self.assertRaises(OSError):
            await asyncio.open_connection('127.0.0.1', route['listen_port'])
        self.assertEqual(self.agent.configs(), saved)
        self.assertFalse(json.loads((self.root/'routes.json').read_text())['enabled'])

    async def test_disabled_agent_rejects_new_forwarding_but_keeps_api_and_deletion(self):
        await self.add_route()
        await self.switch(False)
        with self.assertRaises(relay.RelayError) as raised:
            await self.request('PUT', '/v1/routes/new', {'transport': 'udp', 'listen_port': 20999,
                               'target_ip': '1.1.1.1', 'target_port': 443}, self.agent.revision)
        self.assertEqual(raised.exception.status, 409)
        with self.assertRaises(relay.RelayError) as raised:
            await self.request('PUT', '/v1/measurements/'+'e'*32, {})
        self.assertEqual(raised.exception.status, 409)
        await self.request('DELETE', '/v1/routes/fixture', revision=self.agent.revision)
        self.assertEqual((await self.request('GET', '/v1/routes'))['items'], [])

    async def test_interrupted_enable_recovers_disabled_without_replaying_the_command(self):
        route = await self.add_route()
        await self.switch(False)
        stored = json.loads((self.root/'routes.json').read_text())
        stored['enabled'] = True  # A pending operation takes precedence over this stale flag.
        stored['activations']['b'*32] = {'id':'b'*32, 'enabled':True, 'observed_enabled':False,
                                        'state':'pending', 'revision':stored['revision']}
        (self.root/'routes.json').write_text(json.dumps(stored))
        restarted = relay.Agent(self.root, self.root, '127.0.0.1'); self.agents.append(restarted)
        await restarted.restore()
        result = await self.request('GET', '/v1/activation/'+'b'*32, agent=restarted)
        self.assertEqual((result['state'],result['observed_enabled']), ('failed',False))
        self.assertFalse(restarted.enabled)
        with self.assertRaises(OSError):
            await asyncio.open_connection('127.0.0.1',route['listen_port'])

    async def test_legacy_inventory_defaults_to_enabled_and_receipts_are_bounded(self):
        await self.add_route()
        stored = json.loads((self.root/'routes.json').read_text())
        self.assertTrue(stored['enabled'])
        await self.switch(False)
        for number in range(130):
            await self.switch(False, format(number+100,'032x'))
        self.assertEqual(len(self.agent.activation_receipts),128)
        with self.assertRaises(relay.RelayError) as raised:
            await self.request('PUT','/v1/activation/'+'a'*32,{'enabled':True},stored['revision'])
        self.assertEqual(raised.exception.status,409)

    async def test_pre_activation_inventory_is_restored_without_a_migration_or_disabled_default(self):
        await self.add_route()
        stored=json.loads((self.root/'routes.json').read_text())
        stored.pop('enabled');stored.pop('activations')
        (self.root/'routes.json').write_text(json.dumps(stored))
        for route in self.agent.routes.values():await route.close()
        restarted=relay.Agent(self.root,self.root,'127.0.0.1');self.agents.append(restarted)
        await restarted.restore()
        self.assertTrue(restarted.enabled)
        self.assertEqual((await self.request('GET','/v1/routes',agent=restarted))['items'][0]['state'],'listening')

    async def test_missing_receipt_and_unauthorized_operation_do_not_change_forwarding(self):
        with self.assertRaises(relay.RelayError) as raised:
            await self.request('GET','/v1/activation/'+'a'*32)
        self.assertEqual(raised.exception.status,404)
        with self.assertRaises(relay.RelayError) as raised:
            await self.agent.dispatch('PUT','/v1/activation/'+'a'*32,{}, {'enabled':False}, peer='1.1.1.1')
        self.assertEqual(raised.exception.status,401)
        self.assertTrue(self.agent.enabled)
        self.assertFalse((self.root/'routes.json').exists())

    async def test_measurement_socket_is_closed_by_disable(self):
        await self.add_route()
        value = await self.request('PUT','/v1/measurements/'+'c'*32,
                     {'route_id':'fixture','target_ip':'1.1.1.1','target_port':20997,'key':'a'*64,'ttl_seconds':30})
        await self.switch(False)
        self.assertTrue(all(item.closed for item in self.agent.measurements.values()))
        with socket.socket(type=socket.SOCK_DGRAM) as sock:
            sock.bind(('127.0.0.1',value['listen_port']))

    async def test_private_native_worker_stops_and_restores_without_changing_credentials(self):
        identity = 'c'*32
        for port in range(20800,20999):
            with socket.socket(type=socket.SOCK_DGRAM) as sock:
                try:sock.bind(('127.0.0.1',port))
                except OSError:continue
                break
        binary = shutil.which('openssl') or 'C:/Program Files/Git/usr/bin/openssl.exe'
        subprocess.run([binary,'req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=fixture',
                        '-keyout',str(self.root/'fixture.key'),'-out',str(self.root/'fixture.crt')],check=True,capture_output=True)
        certificate=(self.root/'fixture.crt').read_text();key=(self.root/'fixture.key').read_text()
        profile = {'schema':1,'transport':'hysteria2','generation':identity,'relay_ip':'8.8.8.8',
                   'listen_port':port,'ingress_password':'s'*48,'origin_ip':'1.1.1.1','origin_port':19000,
                   'origin_password':'t'*48,'ingress_certificate':certificate,'ingress_private_key':key,
                   'origin_certificate':certificate,'targets':[{'ip':'1.1.1.1','port':443,'network':'tcp'}],
                   'bandwidth_mbps':100}
        original_spawn = asyncio.create_subprocess_exec
        async def native_fixture(*args,**kwargs):
            if args[0] == sys.executable and args[1] in ('check','run'):
                code = 'pass' if args[1]=='check' else (
                    'import socket,time; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); '
                    's.bind(("127.0.0.1",'+str(port)+')); time.sleep(60)')
                return await original_spawn(sys.executable,'-c',code,**kwargs)
            return await original_spawn(*args,**kwargs)
        async def ready():
            for _ in range(100):
                if self.agent.private_transport.status(identity)['state']=='listening':return
                await asyncio.sleep(.02)
            self.fail('Native worker did not start')
        with patch.object(self.agent.private_transport,'binary',return_value=Path(sys.executable)), \
             patch.object(asyncio,'create_subprocess_exec',native_fixture):
            await self.request('PUT','/v1/private-transports/'+identity,profile,self.agent.revision)
            await ready()
            before=(self.root/'private-transport'/identity/'request.json').read_bytes()
            process=self.agent.private_transport.processes[identity]
            await self.switch(False)
            self.assertIsNotNone(process.returncode)
            self.assertFalse(self.agent.private_transport.tasks)
            self.assertEqual(self.agent.private_transport.status(identity)['state'],'disabled')
            with socket.socket(type=socket.SOCK_DGRAM) as sock:sock.bind(('127.0.0.1',port))
            await self.agent.private_transport.restore()
            self.assertFalse(self.agent.private_transport.tasks)
            with self.assertRaises(relay.RelayError) as raised:
                await self.request('PUT','/v1/private-transports/'+'d'*32,{**profile,'generation':'d'*32},self.agent.revision)
            self.assertEqual(raised.exception.status,409)
            result=await self.switch(True,'b'*32)
            self.assertEqual(result['state'],'applied')
            self.assertEqual(self.agent.private_transport.status(identity)['state'],'listening')
            self.assertEqual((self.root/'private-transport'/identity/'request.json').read_bytes(),before)


if __name__ == '__main__':
    unittest.main()
