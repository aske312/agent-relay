import asyncio
import errno
import hashlib
import importlib.util
import json
from pathlib import Path
import socket
import ssl
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch, Mock
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'protocol-images/relay-agent'))
import addresses


spec = importlib.util.spec_from_file_location('relay_agent_runtime', Path(__file__).resolve().parents[1] / 'protocol-images/relay-agent/agent.py')
relay = importlib.util.module_from_spec(spec)
spec.loader.exec_module(relay)
client_spec = importlib.util.spec_from_file_location('relay_pro_client', Path(__file__).resolve().parents[1] / 'protocol-images/relay-agent/client.py')
pro_client = importlib.util.module_from_spec(client_spec)
client_spec.loader.exec_module(pro_client)


def free_port():
    for port in range(relay.PORT_MIN, relay.PORT_MAX + 1):
        with socket.socket() as probe:
            try: probe.bind(('127.0.0.1', port))
            except OSError: continue
            return port
    raise RuntimeError('No isolated test port available')


class ValidationTests(unittest.TestCase):
    def test_udp_socket_feedback_updates_local_error_categories(self):
        route = relay.RelayRoute({'id': 'test', 'transport': 'udp', 'listen_port': 20001, 'target_ip': '1.1.1.1', 'target_port': 443})
        route.error_received(OSError(errno.EMSGSIZE, 'private OS detail'))
        upstream = relay.UpstreamUDP(route, ('127.0.0.1', 12345))
        upstream.error_received(OSError(errno.ENETUNREACH, 'private OS detail'))
        upstream.error_received(OSError(errno.ECONNREFUSED, 'private OS detail'))
        self.assertEqual(route.error_counts, {'udp_message_too_large': 1, 'udp_network_unreachable': 1, 'udp_upstream_error': 1})
        self.assertEqual(route.dropped_packets, 0)
        self.assertNotIn('private OS detail', json.dumps(route.error_counts))

    def test_tcp_and_udp_admission_share_memory_without_evicting_active_slots(self):
        buffers = relay.UDPReceiveBudget(4*1048576)
        buffers.used = 3*1048576
        pool = relay.SessionBudget(20, 4*1048576, buffers)
        tcp = relay.RelayRoute({'transport':'tcp'}, session_budget=pool)
        udp = relay.RelayRoute({'transport':'udp'}, session_budget=pool)
        first, second = tcp.admit(), tcp.admit()
        self.assertIsNotNone(first);self.assertIsNotNone(second)
        self.assertIsNone(tcp.admit());self.assertIsNone(udp.admit())
        first.release()
        third = udp.admit();self.assertIsNotNone(third)
        self.assertEqual(pool.memory_used,512*1024+65536)
        second.release();third.release()
        self.assertEqual((pool.used,pool.memory_used),(0,0))

    def test_memory_sizing_observes_own_cgroup_and_parent_in_both_linux_layouts(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary);proc=root/'proc';groups=root/'cgroup'
            (proc/'self').mkdir(parents=True);(proc/'meminfo').write_text('MemTotal: 4194304 kB\n')
            (proc/'self/cgroup').write_text('0::/parent/agent')
            (groups/'parent/agent').mkdir(parents=True)
            (groups/'memory.max').write_text('max')
            (groups/'parent/memory.max').write_text(str(1024**3))
            (groups/'parent/agent/memory.max').write_text(str(512*1048576))
            self.assertEqual(relay.available_memory(proc,groups),512*1048576)
            (proc/'self/cgroup').write_text('4:memory:/parent/agent')
            (groups/'memory/parent/agent').mkdir(parents=True)
            (groups/'memory/parent/memory.limit_in_bytes').write_text(str(768*1048576))
            (groups/'memory/parent/agent/memory.limit_in_bytes').write_text(str(512*1048576))
            self.assertEqual(relay.available_memory(proc,groups),512*1048576)

    def test_resource_auto_limits_scale_with_ram_and_respect_descriptor_reserve(self):
        small = relay.resource_limits(memory=1024**3, descriptors=131072)
        large = relay.resource_limits(memory=4*1024**3, descriptors=131072)
        self.assertGreater(small['max_sessions'], 128)
        self.assertGreater(large['max_sessions'], small['max_sessions'])
        self.assertGreater(large['udp_budget_mib'], small['udp_budget_mib'])
        self.assertEqual(small['max_sessions_per_route'], small['max_sessions'])
        self.assertEqual(small['statistics_reset_seconds'], 86400)
        self.assertEqual(relay.resource_limits(memory=4*1024**3, descriptors=1024)['max_sessions'], 384)
        for value in ({'max_sessions': True}, {'udp_budget_mib': -1}, {'udp_budget_mib': 65000},
                      {'max_sessions': 65536}, {'tcp_idle_seconds': 0}, {'udp_idle_seconds': 9},
                      {'statistics_reset_seconds': 1}, {'max_sessions': 200, 'max_sessions_per_route': 201}, {'unknown': 1}):
            with self.subTest(value=value), self.assertRaises(relay.RelayError):
                relay.resource_limits(value, memory=1024**3, descriptors=131072)

    def test_recent_counters_expire_without_polling_and_daily_reset_preserves_window(self):
        with patch.object(relay.time, 'monotonic', return_value=1000):
            route = relay.RelayRoute({'id':'stats'})
            route.failure('udp_buffer_full', dropped=True)
        with patch.object(relay.time, 'monotonic', return_value=1059):
            route.failure('tcp_connect_error')
            self.assertEqual(route.recent.snapshot()['errors'], 2)
            route.last_reset = 1059-86400
            route.sent = 12345
            route.reset_statistics_if_due()
            self.assertEqual(route.errors, 0)
            self.assertEqual(route.sent, 12345)
            self.assertEqual(route.recent.snapshot()['errors'], 2)
        with patch.object(relay.time, 'monotonic', return_value=1060):
            self.assertEqual(route.recent.snapshot()['errors'], 1)
            self.assertEqual(route.recent.snapshot()['dropped_packets'], 0)
        with patch.object(relay.time, 'monotonic', return_value=1120):
            self.assertEqual(route.recent.snapshot()['errors'], 0)

    def test_shared_session_pool_borrows_capacity_and_releases_idempotently(self):
        pool = relay.SessionBudget(300)
        first, second = [relay.RelayRoute({'id': str(index)}, session_budget=pool) for index in range(2)]
        slots = [first.admit() for _ in range(299)]
        self.assertTrue(all(slots))
        other = second.admit();self.assertIsNotNone(other)
        self.assertIsNone(first.admit())
        slots[0].release();slots[0].release()
        self.assertEqual(pool.used, 299)
        again = second.admit();self.assertIsNotNone(again)
        for slot in [*slots, other, again]: slot.release()
        self.assertEqual(pool.used, 0)

    def test_large_kernel_receive_limit_still_allows_64_udp_sessions(self):
        # Linux doubles SO_RCVBUF. On hosts with a raised rmem_max the
        # requested size, rather than the usual kernel clamp, determines use.
        class LinuxSocket:
            def setsockopt(self, level, option, size):
                self.allocated = size * 2

            def getsockopt(self, level, option):
                return self.allocated

        budget = relay.UDPReceiveBudget()
        sockets = [LinuxSocket() for _ in range(65)]
        listener = budget.reserve(sockets[0], 256 * 1024, shared=True)
        sessions = [budget.reserve(sock) for sock in sockets[1:]]
        self.assertTrue(all(size >= 256 * 1024 for size in sessions))
        self.assertLessEqual(budget.used, budget.limit)
        for sock in sockets:
            budget.release(sock)
        self.assertEqual(budget.used, 0)

    def test_constrained_udp_pool_rejects_new_clients_without_shrinking_live_buffers(self):
        class LinuxSocket:
            def setsockopt(self, level, option, size): self.size = size * 2
            def getsockopt(self, level, option): return self.size
        budget = relay.UDPReceiveBudget(16 * 1024 * 1024)
        sockets = [LinuxSocket() for _ in range(9)]
        for sock in sockets[:8]: budget.reserve(sock)
        before = budget.used
        with self.assertRaises(OSError): budget.reserve(sockets[8])
        budget.rebalance()
        self.assertEqual(budget.used, before)
        self.assertTrue(all(sock.size == 2*1024*1024 for sock in sockets[:8]))
        self.assertNotIn(sockets[8], budget.allocations)
        budget.release(sockets[0]);budget.reserve(sockets[8])
        for sock in sockets: budget.release(sock);budget.release(sock)
        self.assertEqual(budget.used, 0)
        self.assertEqual(budget.allocations, {})

    def test_half_gib_default_funds_full_buffers_until_admission_limit(self):
        class LinuxSocket:
            def setsockopt(self, level, option, size): self.size = size * 2
            def getsockopt(self, level, option): return self.size
        budget = relay.UDPReceiveBudget()
        self.assertEqual(budget.used, 0)
        sockets = [LinuxSocket() for _ in range(257)]
        for sock in sockets[:256]: budget.reserve(sock)
        with self.assertRaises(OSError): budget.reserve(sockets[256])
        self.assertEqual(budget.used, budget.limit)
        self.assertTrue(all(sock.size == 2*1024*1024 for sock in sockets[:256]))
        for sock in sockets: budget.release(sock)
        self.assertEqual(budget.used, 0)

    def test_kernel_buffer_floor_cannot_overcommit_budget_during_pressure(self):
        class ClampedSocket:
            def setsockopt(self, level, option, size): self.size = 6 * 1024 * 1024
            def getsockopt(self, level, option): return self.size
        budget = relay.UDPReceiveBudget(8 * 1024 * 1024)
        first, excess = ClampedSocket(), ClampedSocket()
        budget.reserve(first)
        with self.assertRaises(OSError): budget.reserve(excess)
        self.assertEqual(budget.used, 6 * 1024 * 1024)
        self.assertEqual(budget.allocated(excess), 0)
        budget.release(first)
        self.assertEqual(budget.used, 0)

    def test_kernel_clamp_is_rejected_without_claiming_full_buffer_or_charging_it(self):
        class Clamped:
            def setsockopt(self, level, option, size): pass
            def getsockopt(self, level, option): return 425984
        budget=relay.UDPReceiveBudget();sock=Clamped()
        with self.assertRaises(OSError):budget.reserve(sock)
        self.assertEqual(budget.used,0)
        self.assertEqual(budget.allocations,{})

    def test_only_dns_confirmed_domains_are_eligible(self):
        inventory = {'ipv4': ['8.8.8.8'], 'ipv6': [], 'domains': ['valid.example', 'mixed.example', 'empty.example', 'cdn.example'], 'cdn_domains': ['cdn.example']}
        resolve = lambda name: {'valid.example': ['8.8.8.8'], 'mixed.example': ['8.8.8.8', '1.1.1.1'], 'empty.example': [], 'cdn.example': ['104.16.0.1']}[name]
        value = addresses.verify_domains(inventory, resolve)
        self.assertEqual(value['domains'], ['valid.example', 'cdn.example'])
        self.assertEqual(value['cdn_domains'], ['cdn.example'])
        self.assertEqual({item['domain']: item['state'] for item in value['domain_checks']}, {'valid.example': 'verified', 'mixed.example': 'mismatch', 'empty.example': 'unresolved', 'cdn.example': 'dns_only'})
        self.assertEqual(len(inventory['domains']), 4)

    def test_udp_overload_is_counted_without_recording_payload_or_client_address(self):
        from types import SimpleNamespace
        async def congested():
            route = relay.RelayRoute({'id': 'test', 'transport': 'udp'})
            transport = SimpleNamespace(get_write_buffer_size=lambda: 1, set_write_buffer_limits=lambda **kw: None)
            sender = relay.UDPWriteQueue(route, transport, 'to_upstream')
            route.sessions[('127.0.0.1', 1234)] = SimpleNamespace(touched=0, writer=sender)
            try:
                for _ in range(100): route.datagram_received(b'private-payload' * 100, ('127.0.0.1', 1234))
                route.error_received(OSError('secret operating system detail'))
                status = route.status()
                drops = status['diagnostics']['dropped_packets']
                self.assertGreater(drops, 0)
                self.assertEqual(status['errors'], drops + 1)
                self.assertEqual(status['diagnostics']['error_counts'], {'udp_buffer_full': drops, 'udp_listener_error': 1})
                self.assertEqual(status['diagnostics']['udp_send_drops_to_upstream'], drops)
                self.assertNotIn('private-payload', json.dumps(status))
                self.assertNotIn('secret operating', json.dumps(status))
            finally: sender.close()
        asyncio.run(congested())

    def test_inventory_collects_transport_names_but_not_panel_hostname_or_web_aliases(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root/'environment').write_text('PUBLIC_DOMAIN=panel.example\nCDN_DOMAIN=edge.example\nADMIN_PASSWORD=never-publish\n')
            (root/'hostname').write_text('relay.example\n')
            (root/'hosts').write_text('8.8.4.4 alias.example\n10.0.0.1 private.example\n')
            (root/'Caddyfile').write_text('https://web.example:19443, other.example {\n reverse_proxy hidden.example:8000\n}\n')
            with patch('socket.getaddrinfo', side_effect=AssertionError('Discovery must not probe DNS')):
                value = addresses.discover({'public_ip':'8.8.8.8','domains':['manual.example']}, addresses=['8.8.8.8','8.8.4.4','2606:4700::1111','fe80::1','10.0.0.1'], environment_paths=[root/'environment'],endpoint_paths=[],caddy_root=root,hostname_path=root/'hostname',hosts_path=root/'hosts')
            self.assertEqual(value['ipv4'],['8.8.8.8','8.8.4.4'])
            self.assertEqual(value['ipv6'],['2606:4700::1111'])
            self.assertEqual(set(value['domains']),{'manual.example','edge.example'})
            self.assertEqual(value['cdn_domains'], ['edge.example'])
            self.assertNotIn('never-publish',json.dumps(value))
            self.assertNotIn('hidden.example',json.dumps(value))

    def test_transport_sources_include_real_environment_and_active_network_bindings(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder); data=root/'data';data.mkdir()
            (root/'environment').write_text('PUBLIC_DOMAIN=panel.example\nPUBLIC_ENDPOINT=endpoint.example\nVLESS_CDN_DOMAIN=edge.example\nCDN_DOMAIN=retired.example\nTLS_DOMAIN="broken\nDATA_DIR="'+str(data).replace('\\','/')+'"\n')
            settings={'cdn_domains':['stale-legacy.example'],'route_registry':{'schema':1,'bindings':[
                {'address':'cdn.example','kind':'cdn','state':'active'},
                {'address':'tls.example','kind':'tls_relay','state':'active'},
                {'address':'udp.example','kind':'udp_relay','state':'active'},
                {'address':'retired.example','kind':'cdn','state':'retired'},
                {'address':'remote.example','kind':'cdn','state':'active','relay_host_id':'other'},
            ]}}
            (data/'network-endpoints.json').write_text(json.dumps(settings))
            value=addresses.discover({'public_ip':'8.8.8.8'},addresses=['8.8.8.8'],environment_paths=[root/'environment'],endpoint_paths=[data/'network-endpoints.json'])
            self.assertEqual(set(value['domains']),{'edge.example','cdn.example','tls.example','udp.example','endpoint.example'})
            self.assertEqual(set(value['cdn_domains']),{'edge.example','cdn.example'})
            (data/'network-endpoints.json').write_text(json.dumps({'cdn_domain':'old-cdn.example','tls_relay_domains':['old-tls.example'],'udp_relay_domain':'old-udp.example'}))
            value=addresses.discover({},addresses=[],environment_paths=[],endpoint_paths=[data/'network-endpoints.json'])
            self.assertEqual(set(value['domains']),{'old-cdn.example','old-tls.example','old-udp.example'})

    def test_cdn_requires_supported_ipv4_proxy_and_direct_dns_is_not_a_cdn(self):
        names={'proxy.example':['104.16.0.1','2606:4700::1'],'foreign.example':['1.1.1.1'],
               'direct.example':['8.8.8.8'],'mixed.example':['104.16.0.1','1.1.1.1'],
               'ipv6.example':['2606:4700::1'],'private.example':['127.0.0.1']}
        value=addresses.verify_domains({'ipv4':['8.8.8.8'],'ipv6':[],'domains':list(names),'cdn_domains':list(names)},names.__getitem__)
        self.assertEqual(value['domains'],['proxy.example','direct.example'])
        self.assertEqual(value['cdn_domains'],['proxy.example'])

    def test_export_never_falls_back_to_unverified_or_stale_domain_names(self):
        import datetime
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);config={'public_ip':'8.8.8.8','domains':['manual.example'],'cdn_domains':['cdn.example']}
            for invalid in (None,'{broken','[]'):
                file=root/'addresses.json'
                if invalid is None:file.unlink(missing_ok=True)
                else:file.write_text(invalid)
                value=addresses.read_inventory(root,config)
                self.assertEqual(value['domains'],[]);self.assertEqual(value['cdn_domains'],[])
                self.assertEqual(value['ipv4'],['8.8.8.8'])
            receipt=addresses.verify_domains({'ipv4':['8.8.8.8'],'ipv6':[],'domains':['manual.example','cdn.example'],'cdn_domains':['cdn.example']},lambda name:['8.8.8.8'] if name=='manual.example' else ['104.16.0.1'])
            now=datetime.datetime.now(datetime.timezone.utc)
            for seconds,eligible in ((0,True),(901,False),(-120,False)):
                value={**receipt,'updated_at':(now-datetime.timedelta(seconds=seconds)).isoformat()}
                (root/'addresses.json').write_text(json.dumps(value))
                self.assertEqual(bool(addresses.read_inventory(root,config)['domains']),eligible)
            receipt['updated_at']=now.isoformat();receipt.pop('eligibility_schema')
            (root/'addresses.json').write_text(json.dumps(receipt))
            self.assertEqual(addresses.read_inventory(root,config)['domains'],[])

    def test_client_accepts_selected_api_port_but_rejects_route_and_invalid_ports(self):
        for port in (9443, 9444, 19443, 65535):
            self.assertEqual(pro_client.RelayClient(f'https://8.8.8.8:{port}', 'x' * 64, 'a' * 64).port, port)
        for url in ('https://8.8.8.8', 'https://8.8.8.8:80', 'https://8.8.8.8:20000', 'https://8.8.8.8:20999', 'https://8.8.8.8:65536'):
            with self.subTest(url=url), self.assertRaises(ValueError): pro_client.RelayClient(url, 'x' * 64, 'a' * 64)

    def test_targets_cannot_escape_to_private_metadata_dns_or_self(self):
        body = {'transport': 'tcp', 'listen_port': 20001, 'target_ip': '1.1.1.1', 'target_port': 443}
        for ip in ('127.0.0.1', '10.0.0.1', '169.254.169.254', '100.64.0.1', '224.0.0.1', '0.0.0.0', '192.168.1.1', 'example.org', '::ffff:1.1.1.1', '2606:4700::1111'):
            with self.subTest(ip=ip), self.assertRaises(relay.RelayError):
                relay.validate_route('test', {**body, 'target_ip': ip})
        with self.assertRaises(relay.RelayError): relay.validate_route('test', body, ['1.1.1.1'])
        for fields in ({'listen_port': 80}, {'target_port': True}, {'transport': 'shell'}, {'extra': 'exec'}):
            with self.assertRaises(relay.RelayError): relay.validate_route('test', {**body, **fields})
        with self.assertRaises(relay.RelayError): relay.validate_route('../../bad', body)

    def test_pro_client_pins_before_sending_auth_and_never_follows_redirects(self):
        token = 'x' * 64
        client = pro_client.RelayClient('https://8.8.8.8:9443', token, 'a' * 64)
        with patch.object(pro_client.http.client, 'HTTPSConnection') as factory:
            connection = factory.return_value
            connection.sock.getpeercert.return_value = b'untrusted certificate'
            with self.assertRaises(pro_client.AgentAPIError) as error: client.request('GET', '/v1/status')
            self.assertEqual(error.exception.status, 495)
            connection.request.assert_not_called()
            connection.close.assert_called_once()


class LiveMemoryTests(unittest.TestCase):
    def test_host_and_parent_cgroup_memory_leave_real_room_for_other_services(self):
        mib=1048576
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);proc=root/'proc';groups=root/'groups'
            (proc/'self').mkdir(parents=True);(groups/'parent/agent').mkdir(parents=True)
            (proc/'meminfo').write_text('MemTotal: 4194304 kB\nMemAvailable: 1048576 kB\n')
            (proc/'self/cgroup').write_text('0::/parent/agent\n')
            (groups/'parent/agent/memory.max').write_text(str(512*mib))
            (groups/'parent/agent/memory.current').write_text(str(480*mib))
            self.assertEqual(relay.memory_headroom(proc,groups),0)
            (groups/'parent/agent/memory.current').write_text(str(128*mib))
            self.assertEqual(relay.memory_headroom(proc,groups),320*mib)
            (groups/'parent/memory.max').write_text(str(256*mib))
            (groups/'parent/memory.current').write_text(str(128*mib))
            self.assertEqual(relay.memory_headroom(proc,groups),96*mib)
            (proc/'meminfo').write_text('MemTotal: 4194304 kB\nMemAvailable: 32768 kB\n')
            self.assertEqual(relay.memory_headroom(proc,groups),0)
            (proc/'meminfo').write_text('MemTotal: 4194304 kB\nMemAvailable: 1048576 kB\n')
            (proc/'self/cgroup').write_text('2:memory:/parent/agent\n')
            folder=groups/'memory/parent/agent';folder.mkdir(parents=True)
            (folder/'memory.limit_in_bytes').write_text(str(256*mib))
            (folder/'memory.usage_in_bytes').write_text(str(128*mib))
            self.assertEqual(relay.memory_headroom(proc,groups),96*mib)

    def test_new_admissions_wait_for_actual_memory_recovery_without_evicting_streams(self):
        now=[0.0];room=[256*1024]
        pressure=relay.MemoryPressure(lambda:room[0],lambda:now[0],reclaim=lambda:None)
        pool=relay.SessionBudget(100,pressure=pressure)
        route=relay.RelayRoute({'transport':'udp'},session_budget=pool)
        slots=[route.admit() for _ in range(4)]
        self.assertTrue(all(slots));self.assertIsNone(route.admit())
        slots[0].release()
        self.assertIsNone(route.admit(),'Closing a slot does not prove that native memory was returned')
        room[0]=0;now[0]=.2
        self.assertIsNone(route.admit());self.assertEqual(pool.used,3)
        room[0]=65536;now[0]=.4
        recovered=route.admit();self.assertIsNotNone(recovered)
        for slot in [*slots,recovered]:slot.release()
        self.assertEqual(pool.used,0)

    def test_tls_reserves_pre_authentication_memory_without_a_fixed_active_session_cap(self):
        mib=1048576
        pool=relay.SessionBudget(500,16*mib,relay.UDPReceiveBudget(mib))
        route=relay.RelayRoute({'transport':'tcp','auth':{'type':'tls-connect'}},session_budget=pool)
        pending=[route.admit() for _ in range(8)]
        self.assertTrue(all(pending));self.assertIsNone(route.admit())
        for slot in pending:slot.authenticated()
        self.assertEqual(pool.memory_used,4*mib)
        extra=route.admit();self.assertIsNotNone(extra)
        for slot in [*pending,extra]:slot.release()
        pool=relay.SessionBudget(500,512*mib,relay.UDPReceiveBudget(mib),pressure=relay.MemoryPressure(lambda:None))
        route=relay.RelayRoute({'transport':'tcp','auth':{'type':'tls-connect'}},session_budget=pool)
        streams=[]
        for _ in range(300):
            slot=route.admit();self.assertIsNotNone(slot);slot.authenticated();streams.append(slot)
        self.assertEqual(pool.used,300)
        for slot in streams:slot.release()

    def test_udp_kernel_reservations_observe_the_same_live_memory_guard(self):
        pressure=relay.MemoryPressure(lambda:128*1024,reclaim=lambda:None)
        budget=relay.UDPReceiveBudget(4*1048576);budget.pressure=pressure
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
            with self.assertRaisesRegex(OSError,'live memory reserve'):
                budget.reserve(sock)
        self.assertEqual(budget.used,0);self.assertEqual(budget.allocations,{})

    def test_pressure_reclaims_retained_memory_and_throttles_collection_without_restart(self):
        now=[0.0];room=[0];collected=[]
        def reclaim():
            collected.append(now[0]);room[0]=64*1048576
        pressure=relay.MemoryPressure(lambda:room[0],lambda:now[0],reclaim=reclaim)
        self.assertTrue(pressure.fits(1048576));self.assertEqual(collected,[0.0])
        room[0]=0;now[0]=.2
        self.assertFalse(pressure.fits(1048576));self.assertEqual(collected,[0.0])
        now[0]=1.2
        self.assertTrue(pressure.fits(1048576));self.assertEqual(collected,[0.0,1.2])


class AgentTests(unittest.IsolatedAsyncioTestCase):
    async def test_idle_agent_reclaims_memory_without_waiting_for_a_new_connection(self):
        calls=[]
        pressure=relay.MemoryPressure(lambda:0,reclaim=lambda:calls.append('reclaimed'))
        self.agent.session_budget.pressure=pressure
        task=asyncio.create_task(self.agent.watch_memory())
        try:
            await asyncio.sleep(.02)
            self.assertEqual(calls,['reclaimed'])
            self.assertEqual(self.agent.routes,{})
        finally:
            task.cancel();await asyncio.gather(task,return_exceptions=True)

    async def test_live_memory_reclamation_preserves_an_existing_tcp_stream(self):
        async def echo(reader,writer):
            try:
                while data:=await reader.read(65536):writer.write(data);await writer.drain()
            finally:writer.close()
        origin=await asyncio.start_server(echo,'127.0.0.1',0)
        room=[64*1048576];now=[0.0]
        pressure=relay.MemoryPressure(lambda:room[0],lambda:now[0])
        pool=relay.SessionBudget(100,pressure=pressure)
        route=relay.RelayRoute({**self.body,'listen_port':0,'target_ip':'127.0.0.1','target_port':origin.sockets[0].getsockname()[1]},
                               '127.0.0.1',session_budget=pool)
        await route.start();writer=None
        try:
            reader,writer=await asyncio.open_connection('127.0.0.1',route.server.sockets[0].getsockname()[1])
            writer.write(b'before');await writer.drain()
            self.assertEqual(await asyncio.wait_for(reader.readexactly(6),3),b'before')
            room[0]=0;now[0]=1.0
            self.assertIsNone(route.admit());self.assertEqual(pool.used,1)
            writer.write(b'after');await writer.drain()
            self.assertEqual(await asyncio.wait_for(reader.readexactly(5),3),b'after')
            self.assertEqual(pool.used,1)
        finally:
            if writer:writer.close()
            await route.close();origin.close();await origin.wait_closed()

    async def test_over_128_udp_clients_share_real_pool_and_close_frees_every_slot(self):
        class Echo(asyncio.DatagramProtocol):
            def connection_made(self, transport): self.transport = transport
            def datagram_received(self, data, peer): self.transport.sendto(data, peer)
        loop = asyncio.get_running_loop()
        origin, _ = await loop.create_datagram_endpoint(Echo, local_addr=('127.0.0.1',0))
        pool = relay.SessionBudget(302)
        budget = relay.UDPReceiveBudget(640*1024*1024)
        routes = [relay.RelayRoute({**self.body, 'id':str(n), 'transport':'udp', 'listen_port':0,
                  'target_ip':'127.0.0.1','target_port':origin.get_extra_info('sockname')[1]},
                  '127.0.0.1', session_budget=pool, buffer_budget=budget) for n in range(2)]
        clients = []
        try:
            for route in routes: await route.start()
            for index in range(300):
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM);clients.append(sock)
                sock.setblocking(False);sock.bind(('127.0.0.1',0))
                body = str(index).encode()
                await loop.sock_sendto(sock, body, routes[0].transport.get_extra_info('sockname'))
                self.assertEqual(await asyncio.wait_for(loop.sock_recv(sock,128),3),body)
            await loop.sock_sendto(clients[0],b'other',routes[1].transport.get_extra_info('sockname'))
            self.assertEqual(await asyncio.wait_for(loop.sock_recv(clients[0],128),3),b'other')
            self.assertEqual(pool.used,301)
            status = routes[0].status()
            self.assertEqual(status['sessions'],300)
            self.assertEqual(status['diagnostics']['interval']['new_sessions'],300)
            self.assertEqual(status['diagnostics']['session_budget_used'],301)
        finally:
            for sock in clients: sock.close()
            for route in routes: await route.close()
            origin.close();await asyncio.sleep(0)
        self.assertEqual(pool.used,0)
        self.assertEqual(budget.used,0)

    @unittest.skipUnless(sys.platform == 'linux', 'Linux kernel receive-queue regression')
    async def test_udp_return_burst_fits_full_buffer_before_event_loop_can_drain(self):
        loop=asyncio.get_running_loop()
        origin=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);origin.bind(('127.0.0.1',0));origin.setblocking(False)
        client=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);client.bind(('127.0.0.1',0));client.setblocking(False)
        client.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,1048576)
        route=relay.RelayRoute({**self.body,'transport':'udp','listen_port':0,'target_ip':'127.0.0.1',
                               'target_port':origin.getsockname()[1]},'127.0.0.1')
        await route.start()
        try:
            await loop.sock_sendto(client,b'begin',route.transport.get_extra_info('sockname'))
            _,peer=await asyncio.wait_for(loop.sock_recvfrom(origin,128),2)
            session=next(iter(route.sessions.values()))
            self.assertGreaterEqual(session.receive_buffer_bytes,2097152)
            # A real queued burst, with no opportunity for the relay to read mid-batch.
            origin.setblocking(True)
            for sequence in range(256):origin.sendto(sequence.to_bytes(4,'big')+bytes(1196),peer)
            received=set()
            for _ in range(256):
                data=await asyncio.wait_for(loop.sock_recv(client,2048),2)
                self.assertEqual(len(data),1200);received.add(int.from_bytes(data[:4],'big'))
            self.assertEqual(received,set(range(256)))
        finally:
            origin.close();client.close();await route.close()

    async def test_daily_error_reset_preserves_live_udp_peer_and_recent_failures(self):
        class Echo(asyncio.DatagramProtocol):
            def connection_made(self, transport): self.transport=transport
            def datagram_received(self, data, peer): self.transport.sendto(data,peer)
        loop=asyncio.get_running_loop()
        origin,_=await loop.create_datagram_endpoint(Echo,local_addr=('127.0.0.1',0))
        route=relay.RelayRoute({**self.body,'transport':'udp','target_ip':'127.0.0.1','target_port':origin.get_extra_info('sockname')[1]},'127.0.0.1')
        await route.start()
        try:
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as client:
                client.setblocking(False);client.bind(('127.0.0.1',0))
                await loop.sock_sendto(client,b'before',route.transport.get_extra_info('sockname'))
                self.assertEqual(await asyncio.wait_for(loop.sock_recv(client,128),3),b'before')
                peer=next(iter(route.sessions.values()))
                route.failure('udp_upstream_error');route.last_reset-=86400
                status=route.status()
                self.assertEqual(status['errors'],0)
                self.assertEqual(status['diagnostics']['interval']['errors'],1)
                self.assertIs(next(iter(route.sessions.values())),peer)
                await loop.sock_sendto(client,b'after',route.transport.get_extra_info('sockname'))
                self.assertEqual(await asyncio.wait_for(loop.sock_recv(client,128),3),b'after')
                self.assertEqual(route.recent.snapshot()['new_sessions'],1)
        finally:
            await route.close();origin.close();await asyncio.sleep(0)

    async def test_pending_udp_jumbo_packets_have_bounded_memory_and_cancelled_tasks_free_slots(self):
        route=relay.RelayRoute({**self.body,'transport':'udp'})
        peer=('127.0.0.1',1)
        with patch.object(route,'track') as track:
            route.datagram_received(bytes(65000),peer)
            track.call_args.args[0].close()
            route.datagram_received(bytes(65000),peer)
        self.assertEqual(len(route.pending[peer]),1)
        self.assertEqual(route.error_counts,{'udp_pending_full':1})
        await route.close()
        self.assertEqual(route.session_budget.used,0)

    def private_profile(self, identity):
        return {'schema':1,'transport':'hysteria2','generation':identity,'relay_ip':'8.8.8.8','listen_port':20099,
                'ingress_password':'a'*48,'ingress_certificate':'synthetic-certificate-'+'c'*128,
                'ingress_private_key':'synthetic-private-key-'+'d'*128,'origin_ip':'9.9.9.9','origin_port':19443,
                'origin_password':'b'*48,'origin_certificate':'synthetic-certificate-'+'e'*128,
                'bandwidth_mbps':1000,'targets':[{'ip':'9.9.9.9','port':443,'network':'tcp'}]}

    async def test_private_generation_is_immutable_and_public_status_never_contains_keys(self):
        identity='a'*32;body=self.private_profile(identity);path='/v1/private-transports/'+identity
        with patch.object(self.agent.private_transport,'start'):
            first=await self.agent.dispatch('PUT',path,self.headers,body)
            self.assertEqual(await self.agent.dispatch('PUT',path,self.headers,body),first)
            self.assertEqual(await self.agent.dispatch('GET',path,self.headers,{}),first)
            text=json.dumps(first)
            for key in ('ingress_password','origin_password','ingress_private_key','ingress_certificate','origin_certificate'):
                self.assertNotIn(body[key],text)
            with self.assertRaises(relay.RelayError) as error:
                await self.agent.dispatch('PUT',path,self.headers,{**body,'bandwidth_mbps':999})
            self.assertEqual(error.exception.status,409)
        await self.agent.dispatch('DELETE',path,{**self.headers,'if-match':str(self.agent.revision)},{})
        self.assertEqual((await self.agent.dispatch('GET',path,self.headers,{}))['state'],'absent')

    async def test_retirement_fences_a_late_create_even_when_create_was_never_observed(self):
        identity='b'*32;body=self.private_profile(identity);path='/v1/private-transports/'+identity
        self.assertEqual((await self.agent.dispatch('DELETE',path,self.headers,{}))['state'],'absent')
        with self.assertRaises(relay.RelayError) as error:await self.agent.dispatch('PUT',path,self.headers,body)
        self.assertEqual(error.exception.status,410)
        self.assertEqual(self.agent.private_transport.ports(),[])

    async def test_private_transport_cannot_approve_private_or_unregistered_foreign_targets(self):
        for address in ('127.0.0.1','169.254.169.254','1.1.1.1'):
            body=self.private_profile('c'*32);body['targets'][0]['ip']=address
            with self.subTest(address=address),self.assertRaises(relay.RelayError):
                await self.agent.dispatch('PUT','/v1/private-transports/'+'c'*32,self.headers,body)
        self.assertFalse(self.agent.private_transport.records())

    async def test_private_udp_reservation_blocks_native_route_and_does_not_open_plaintext_fallback(self):
        identity='d'*32;body=self.private_profile(identity)
        with patch.object(self.agent.private_transport,'start'):
            await self.agent.dispatch('PUT','/v1/private-transports/'+identity,self.headers,body)
        snapshot=await self.agent.dispatch('GET','/v1/routes',self.headers,{})
        self.assertEqual(snapshot['private_ingress_ports'],[20099])
        with self.assertRaises(relay.RelayError) as error:
            await self.agent.dispatch('PUT','/v1/routes/collision',self.headers,{**self.body,'transport':'udp','listen_port':20099})
        self.assertEqual(error.exception.status,409)
        await self.agent.private_transport.launch(identity)
        status=await self.agent.dispatch('GET','/v1/private-transports/'+identity,self.headers,{})
        self.assertEqual(status['state'],'failed')  # Bad fixture certificate, no downloader/native runtime.
        self.assertEqual(self.agent.routes,{})
        self.assertNotIn('synthetic',json.dumps(status))

    async def test_bad_address_and_update_caches_do_not_break_status_or_disable_enabled_updates(self):
        (self.agent.config_dir/'updates.json').write_text('{"enabled":true}')
        for invalid in ('[]','{broken','{"state":{}}'):
            (self.agent.config_dir/'addresses.json').write_text(invalid)
            (self.agent.config_dir/'update-status.json').write_text(invalid)
            status=await self.agent.dispatch('GET','/v1/status',self.headers,{})
            self.assertEqual(status['address_checks'],[])
            self.assertEqual(status['addresses']['domains'],[])
            self.assertEqual(status['updates'],{'enabled':True,'interval_hours':24,'state':'unknown'})

    async def test_one_way_tcp_stream_outlives_idle_timeout_in_both_directions(self):
        for direction in ('upload', 'download'):
            with self.subTest(direction=direction), patch.object(relay, 'TCP_IDLE_TIMEOUT', .15):
                async def origin_handler(reader, writer):
                    try:
                        if direction == 'download':
                            await reader.readexactly(1)
                            for _ in range(25):
                                writer.write(b'x' * 1024); await writer.drain(); await asyncio.sleep(.02)
                        else:
                            payload = await reader.read()
                            writer.write(str(len(payload)).encode()); await writer.drain()
                    finally: writer.close()
                origin = await asyncio.start_server(origin_handler, '127.0.0.1', 0)
                route = relay.RelayRoute({**self.body, 'target_ip': '127.0.0.1', 'target_port': origin.sockets[0].getsockname()[1]}, '127.0.0.1')
                await route.start()
                try:
                    reader, writer = await asyncio.open_connection('127.0.0.1', self.body['listen_port'])
                    if direction == 'download':
                        writer.write(b'!'); await writer.drain()
                        self.assertEqual(len(await asyncio.wait_for(reader.read(), 3)), 25 * 1024)
                    else:
                        for _ in range(25):
                            writer.write(b'x' * 1024); await writer.drain(); await asyncio.sleep(.02)
                        writer.write_eof()
                        self.assertEqual(await asyncio.wait_for(reader.read(), 3), str(25 * 1024).encode())
                    self.assertEqual(route.errors, 0)
                    writer.close(); await writer.wait_closed()
                finally:
                    await route.close(); origin.close(); await origin.wait_closed()

    async def test_truly_idle_tcp_session_is_still_closed(self):
        async def idle(reader, writer):
            try: await reader.read()
            finally: writer.close()
        origin = await asyncio.start_server(idle, '127.0.0.1', 0)
        route = relay.RelayRoute({**self.body, 'target_ip': '127.0.0.1', 'target_port': origin.sockets[0].getsockname()[1]}, '127.0.0.1')
        await route.start()
        try:
            with patch.object(relay, 'TCP_IDLE_TIMEOUT', .05):
                reader, writer = await asyncio.open_connection('127.0.0.1', self.body['listen_port'])
                self.assertEqual(await asyncio.wait_for(reader.read(), 2), b'')
                self.assertEqual(route.error_counts, {})
                self.assertEqual(route.idle_closes, 1)
                writer.close(); await writer.wait_closed()
        finally:
            await route.close(); origin.close(); await origin.wait_closed()

    async def test_cached_stream_errors_are_terminal_in_both_directions_and_free_resources(self):
        for side in (0, 2):  # client reader and upstream reader
            for error_type in (TimeoutError, asyncio.TimeoutError, ConnectionResetError, BrokenPipeError):
                with self.subTest(side=side, error=error_type.__name__):
                    async def echo(reader, writer):
                        try:
                            while data := await reader.read(65536):
                                writer.write(data); await writer.drain()
                        except OSError: pass
                        finally: writer.close()
                    origin = await asyncio.start_server(echo, '127.0.0.1', 0)
                    route = relay.RelayRoute({**self.body, 'listen_port':0, 'target_ip':'127.0.0.1',
                        'target_port':origin.sockets[0].getsockname()[1]}, '127.0.0.1')
                    closed = asyncio.Event(); observations = []
                    def released(row):
                        observations.append(row); closed.set()
                    route.diagnostic_closed = released
                    await route.start(); writer = None
                    try:
                        reader, writer = await asyncio.open_connection('127.0.0.1',route.server.sockets[0].getsockname()[1])
                        writer.write(b'healthy'); await writer.drain()
                        self.assertEqual(await asyncio.wait_for(reader.readexactly(7),2),b'healthy')
                        slot = next(iter(route.slots)); source = slot.streams[side]
                        original_read = source.read; rereads = []
                        async def bounded_read(size):
                            if source.exception() is not None: rereads.append(True)
                            # Stop the unfixed spin before it can exhaust the test runner.
                            if len(rereads)>4: raise OSError('Regression guard: repeated failed read')
                            return await original_read(size)
                        source.read = bounded_read
                        failure = error_type('synthetic terminal stream error')
                        source.set_exception(failure)
                        await asyncio.wait_for(closed.wait(),2)
                        self.assertLessEqual(len(rereads),1)
                        kind = 'tcp_transfer_timeout' if isinstance(failure,(TimeoutError, asyncio.TimeoutError)) else 'tcp_transfer_error'
                        self.assertEqual(route.error_counts,{kind:1})
                        self.assertEqual(route.idle_closes,0)
                        self.assertEqual(len(observations),1)
                        prefix='client' if side==0 else 'upstream'
                        self.assertEqual(observations[0][prefix+'_read_error_code'],1 if isinstance(failure,(TimeoutError, asyncio.TimeoutError)) else 2)
                        self.assertLess(observations[0][prefix+'_read_error_traceback_frames'],64)
                        self.assertFalse(route.slots); self.assertFalse(route.tasks); self.assertFalse(route.writers)
                        self.assertEqual((route.session_budget.used,route.session_budget.memory_used),(0,0))
                        depth=0; trace=failure.__traceback__
                        while trace is not None: depth+=1; trace=trace.tb_next
                        self.assertLess(depth,100)
                    finally:
                        if writer: writer.close()
                        await route.close(); origin.close(); await origin.wait_closed()

    async def test_route_shutdown_cancels_idle_pumps_and_releases_the_shared_budget(self):
        async def echo(reader,writer):
            try:
                while data:=await reader.read(65536):writer.write(data);await writer.drain()
            except OSError:pass
            finally:writer.close()
        origin=await asyncio.start_server(echo,'127.0.0.1',0)
        route=relay.RelayRoute({**self.body,'listen_port':0,'target_ip':'127.0.0.1',
            'target_port':origin.sockets[0].getsockname()[1]},'127.0.0.1')
        await route.start();writer=None
        try:
            reader,writer=await asyncio.open_connection('127.0.0.1',route.server.sockets[0].getsockname()[1])
            writer.write(b'healthy');await writer.drain()
            self.assertEqual(await asyncio.wait_for(reader.readexactly(7),2),b'healthy')
            self.assertEqual(route.session_budget.used,1)
            await asyncio.wait_for(route.close(),2)
            self.assertFalse(route.slots);self.assertFalse(route.tasks);self.assertFalse(route.writers)
            self.assertFalse(route.tcp_waiting)
            self.assertEqual((route.session_budget.used,route.session_budget.memory_used),(0,0))
            self.assertEqual(route.error_counts,{})
            self.assertEqual(route.idle_closes,0)
        finally:
            if writer:writer.close()
            await route.close();origin.close();await origin.wait_closed()

    async def test_udp_receive_budget_rejects_excess_sessions_and_releases_on_close(self):
        route = relay.RelayRoute({**self.body, 'transport': 'udp', 'target_ip': '127.0.0.1'}, '127.0.0.1')
        route.buffer_budget = relay.UDPReceiveBudget(2 * 1024 * 1024)
        await route.start()
        try:
            allocated = route.receive_buffer_bytes
            self.assertGreater(allocated, 0)
            self.assertLessEqual(allocated, route.buffer_budget.limit)
            client = ('127.0.0.1', 12345)
            route.pending[client] = [b'fixture']
            await route.new_udp_session(client)
            await asyncio.sleep(0)
            self.assertNotIn(client, route.sessions)
            self.assertNotIn(client, route.pending)
            self.assertEqual(route.error_counts, {'udp_receive_buffer_unavailable': 1})
            self.assertEqual(route.buffer_budget.used, allocated)
        finally:
            await route.close(); await asyncio.sleep(0)
        self.assertEqual(route.buffer_budget.used, 0)

    async def test_closed_udp_upstream_is_removed_and_next_packet_can_reconnect(self):
        route = relay.RelayRoute({**self.body, 'transport': 'udp', 'target_ip': '127.0.0.1'}, '127.0.0.1')
        route.buffer_budget = relay.UDPReceiveBudget()
        await route.start()
        client = ('127.0.0.1', 12345)
        try:
            route.pending[client] = []
            await route.new_udp_session(client)
            session = route.sessions[client]
            listener_bytes = route.receive_buffer_bytes
            session.transport.close()
            await session.closed_future
            self.assertNotIn(client, route.sessions)
            self.assertEqual(route.buffer_budget.used, listener_bytes)
            route.pending[client] = []
            await route.new_udp_session(client)
            replacement = route.sessions[client]
            self.assertIsNot(replacement, session)
            session.connection_lost(None)  # A late old callback cannot remove it.
            self.assertIs(route.sessions[client], replacement)
        finally:
            await route.close()
        self.assertEqual(route.buffer_budget.used, 0)

    async def test_udp_admission_reaps_expired_but_preserves_active_one_way_session(self):
        route = relay.RelayRoute({**self.body, 'transport': 'udp'}, '127.0.0.1')
        now = relay.time.monotonic()
        stale = Mock(touched=now - relay.UDP_SESSION_IDLE_TIMEOUT - 1)
        active = Mock(touched=now, awaiting_since=now - 600)
        route.sessions = {('127.0.0.1', 1): stale, ('127.0.0.1', 2): active}
        client = ('127.0.0.1', 3)
        with patch.object(relay, 'MAX_SESSIONS', 2), patch.object(route, 'track') as track:
            route.datagram_received(b'request', client)
            track.call_args.args[0].close()
        stale.transport.abort.assert_called_once()
        active.transport.close.assert_not_called()
        self.assertIn(('127.0.0.1', 2), route.sessions)
        self.assertIn(client, route.pending)
        self.assertNotIn('session_limit', route.error_counts)

    async def test_three_udp_routes_keep_384_independent_bidirectional_paths(self):
        class Echo(asyncio.DatagramProtocol):
            def connection_made(self, transport): self.transport = transport
            def datagram_received(self, data, addr): self.transport.sendto(data, addr)
        loop = asyncio.get_running_loop()
        origin, _ = await loop.create_datagram_endpoint(Echo, local_addr=('127.0.0.1', 0))
        routes, clients = [], []
        budget = relay.UDPReceiveBudget(1024 * 1024 * 1024)
        try:
            for index in range(3):
                route = relay.RelayRoute({**self.body, 'id': str(index), 'listen_port': 0, 'transport': 'udp', 'target_ip': '127.0.0.1', 'target_port': origin.get_extra_info('sockname')[1]}, '127.0.0.1')
                route.buffer_budget = budget
                await route.start(); routes.append(route)
                route.config['listen_port'] = route.transport.get_extra_info('sockname')[1]
                for number in range(128):
                    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    sock.setblocking(False); sock.bind(('127.0.0.1', 0));clients.append((sock, route, f'{index}:{number}:'.encode() + bytes(1000)))
            # Complete one round-trip per client while keeping every socket open:
            # isolates allocation pressure from intentional listener burst limits.
            for sock, route, body in clients:
                await loop.sock_sendto(sock, body, ('127.0.0.1', route.config['listen_port']))
                try:
                    reply = await asyncio.wait_for(loop.sock_recv(sock, 2048), 3)
                except TimeoutError:
                    self.fail(f'No reply for {body[:12]!r}: {[r.status() for r in routes]} used={budget.used}')
                self.assertEqual(reply, body)
            self.assertEqual([len(route.sessions) for route in routes], [128] * 3)
            for sock, route, body in clients:
                await loop.sock_sendto(sock, body[::-1], ('127.0.0.1', route.config['listen_port']))
                self.assertEqual(await asyncio.wait_for(loop.sock_recv(sock, 2048), 3), body[::-1])
            for start in range(0, len(clients), 32):
                batch = clients[start:start + 32]
                for sock, route, body in batch:
                    await loop.sock_sendto(sock, body, ('127.0.0.1', route.config['listen_port']))
                for sock, _, body in batch:
                    self.assertEqual(await asyncio.wait_for(loop.sock_recv(sock, 2048), 3), body)
            self.assertLessEqual(budget.used, budget.limit)
            self.assertEqual(budget.used, sum(route.status()['diagnostics']['udp_receive_allocated_bytes'] for route in routes))
            self.assertTrue(all(not route.error_counts for route in routes))
        finally:
            for sock, _, _ in clients: sock.close()
            for route in routes: await route.close()
            origin.close(); await asyncio.sleep(0)
        self.assertEqual(budget.used, 0)

    async def test_update_command_is_authenticated_idempotent_and_does_not_change_routes(self):
        identity = 'a'*32; body = {'version': '9.0.0', 'digest': 'sha256:'+'b'*64}
        before = self.agent.revision
        with self.assertRaises(relay.RelayError):
            await self.agent.dispatch('PUT', '/v1/updates/'+identity, {}, body)
        value = await self.agent.dispatch('PUT', '/v1/updates/'+identity, self.headers, body)
        self.assertEqual(value['state'], 'queued')
        self.assertEqual(await self.agent.dispatch('PUT', '/v1/updates/'+identity, self.headers, body), value)
        self.assertEqual(await self.agent.dispatch('GET', '/v1/updates/'+identity, self.headers, {}), value)
        for other_id, other_body in [('c'*32, body), (identity, {**body, 'version': '9.0.1'})]:
            with self.assertRaises(relay.RelayError): await self.agent.dispatch('PUT', '/v1/updates/'+other_id, self.headers, other_body)
        self.assertEqual(self.agent.revision, before)
        (self.agent.state_dir/'update-request.json').unlink()
        for invalid in ({**body, 'version': relay.VERSION}, {**body, 'version': '1.0.0'}, {**body, 'command': 'reboot'}, {**body, 'digest': 'bad'}):
            with self.assertRaises(relay.RelayError): await self.agent.dispatch('PUT', '/v1/updates/'+identity, self.headers, invalid)

    async def test_private_update_source_requires_bound_controller_and_preserves_settings(self):
        source = {'url':'https://controller.example/relay-agent/releases', 'host_id':'a'*32, 'credential':'b'*64}
        saved = self.agent.state_dir/'update-source.json'
        (self.agent.config_dir/'updates.json').write_text('{"enabled":false}')
        (self.agent.config_dir/'channel.json').write_text('{"channel":"test"}')
        for headers, peer in [({}, '1.1.1.1'), (self.headers, '8.8.8.8')]:
            with self.assertRaises(relay.RelayError):
                await self.agent.dispatch('PUT', '/v1/update-source', headers, source, peer=peer)
            self.assertFalse(saved.exists())
        revision = self.agent.revision
        for _ in range(2):
            result = await self.agent.dispatch('PUT', '/v1/update-source', self.headers, source, peer='1.1.1.1')
            self.assertEqual(result, {'configured':True})
        self.assertEqual(json.loads(saved.read_text()), source)
        self.assertEqual(self.agent.revision, revision)
        status = await self.agent.dispatch('GET', '/v1/status', self.headers, {}, peer='1.1.1.1')
        self.assertFalse(status['updates']['enabled'])
        self.assertEqual(status['updates']['channel'], 'test')
        self.assertIn('panel-update-source-v1', status['capabilities'])
        self.assertNotIn(source['credential'], json.dumps(status))
        with self.assertRaises(relay.RelayError):
            await self.agent.dispatch('PUT', '/v1/update-source', self.headers, {**source, 'command':'reboot'}, peer='1.1.1.1')
        self.assertEqual(json.loads(saved.read_text()), source)

    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.token = 'test-token-which-is-not-the-panel-password'
        (root / 'config.json').write_text(json.dumps({'token_sha256': hashlib.sha256(self.token.encode()).hexdigest(), 'own_ips': ['8.8.8.8']}))
        self.agent = relay.Agent(root, root, '127.0.0.1')
        self.agent.security.bind('1.1.1.1', {'origin_ip': '1.1.1.1'})
        self.headers = {'authorization': 'Bearer '+self.token, 'if-match': '0'}
        self.body = {'transport': 'tcp', 'listen_port': free_port(), 'target_ip': '1.1.1.1', 'target_port': 443}

    async def asyncTearDown(self):
        await self.agent.private_transport.close()
        for measurement in self.agent.measurements.values(): measurement.close()
        for route in self.agent.routes.values(): await route.close()
        self.temp.cleanup()

    async def test_measurement_forwards_authenticated_packets_and_is_transient(self):
        class Echo(asyncio.DatagramProtocol):
            def connection_made(self, transport): self.transport=transport
            def datagram_received(self, data, client): self.transport.sendto(data, client)
        loop=asyncio.get_running_loop()
        transport,_=await loop.create_datagram_endpoint(Echo,local_addr=('127.0.0.1',0))
        await self.agent.dispatch('PUT','/v1/routes/test',self.headers,self.body)
        before=(self.agent.state_dir/'routes.json').read_bytes()
        identity='a'*32; key='b'*64
        settings={'route_id':'test','target_ip':'1.1.1.1','target_port':transport.get_extra_info('sockname')[1],'key':key,'ttl_seconds':30}
        validate=relay.validate_measurement
        def local(identity, body, own):
            return {**validate(identity, body, own),'target_ip':'127.0.0.1'}
        try:
            with patch.object(relay,'validate_measurement',side_effect=local):
                started=await self.agent.dispatch('PUT','/v1/measurements/'+identity,self.headers,settings)
                repeated=await self.agent.dispatch('PUT','/v1/measurements/'+identity,self.headers,settings)
            self.assertEqual(started,repeated)
            self.assertNotIn(key,json.dumps(started))
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as client:
                client.setblocking(False); client.bind(('127.0.0.1',0))
                for number in range(100):
                    packet=relay.packet(identity,key,number)
                    await loop.sock_sendto(client,packet,('127.0.0.1',started['listen_port']))
                    self.assertEqual(await asyncio.wait_for(loop.sock_recv(client,2048),3),packet)
            observed=await self.agent.dispatch('GET','/v1/measurements/'+identity,self.headers,{})
            self.assertEqual(observed['received_sequences'],list(range(100)))
            self.assertEqual(observed['returned_sequences'],list(range(100)))
            self.assertEqual(observed['local_drops'],0)
            self.assertEqual((self.agent.state_dir/'routes.json').read_bytes(),before)
            await self.agent.dispatch('DELETE','/v1/measurements/'+identity,self.headers,{})
            self.assertEqual((self.agent.state_dir/'routes.json').read_bytes(),before)
        finally: transport.close()

    async def test_measurement_rejects_untrusted_packets_and_cannot_extend_lifetime(self):
        identity='a'*32; key='b'*64
        settings={'route_id':'test','target_ip':'127.0.0.1','target_port':12345,'key':key,'ttl_seconds':10}
        item=relay.Measurement(identity,settings)
        item.upstream=Mock(); item.upstream.get_write_buffer_size.return_value=0
        for packet in (b'not a test',relay.packet(identity,'c'*64,1),relay.packet('d'*32,key,1),relay.packet(identity,key,101)):
            item.datagram_received(packet,('127.0.0.1',1234))
        item.upstream.sendto.assert_not_called()
        packet=relay.packet(identity,key,1)
        item.datagram_received(packet,('127.0.0.1',1234));item.datagram_received(packet,('127.0.0.1',1234))
        item.upstream.sendto.assert_called_once()
        item.deadline=0
        item.datagram_received(relay.packet(identity,key,2),('127.0.0.1',1234))
        self.assertEqual(item.ingress,{1})
        item.transport=Mock();item.reply(packet)
        self.assertEqual(item.returned,set());item.transport.sendto.assert_not_called()

    async def test_multisize_measurement_is_authenticated_bounded_and_transient(self):
        class Echo(asyncio.DatagramProtocol):
            def connection_made(self, transport): self.transport = transport
            def datagram_received(self, data, peer): self.transport.sendto(data, peer)
        loop = asyncio.get_running_loop()
        origin, _ = await loop.create_datagram_endpoint(Echo, local_addr=('127.0.0.1', 0))
        await self.agent.dispatch('PUT', '/v1/routes/test', self.headers, self.body)
        before = (self.agent.state_dir/'routes.json').read_bytes()
        identity, key = 'a'*32, 'b'*64
        request = dict(route_id='test', target_ip='1.1.1.1', target_port=origin.get_extra_info('sockname')[1],
                       key=key, ttl_seconds=30, packet_sizes=relay.MEASUREMENT_SIZES)
        validate = relay.validate_measurement
        try:
            with patch.object(relay, 'validate_measurement', side_effect=lambda i, b, own: {**validate(i, b, own), 'target_ip': '127.0.0.1'}):
                started = await self.agent.dispatch('PUT', '/v1/measurements/'+identity, self.headers, request)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.bind(('127.0.0.1', 0)); client.setblocking(False)
                for number in range(100):
                    packet = relay.packet(identity, key, number, relay.MEASUREMENT_SIZES)
                    self.assertEqual(len(packet), relay.MEASUREMENT_SIZES[number % 4])
                    if len(packet) != 1200: self.assertIsNone(relay.sequence(packet, identity, key))
                    await loop.sock_sendto(client, packet, ('127.0.0.1', started['listen_port']))
                    self.assertEqual(await asyncio.wait_for(loop.sock_recv(client, 2048), 3), packet)
            observed = await self.agent.dispatch('GET', '/v1/measurements/'+identity, self.headers, {})
            self.assertEqual(observed['sent_sequences'], list(range(100)))
            self.assertEqual(len(observed['rtt_samples']), 100)
            self.assertEqual(observed['packet_sizes'], [256, 768, 1200, 1400])
            self.assertNotIn(key, json.dumps(observed))
            for sizes in ([64], [256, 768, 1200, 1400.0], [256]*100):
                with self.assertRaises(ValueError): validate(identity, {**request, 'packet_sizes': sizes}, [])
            await self.agent.dispatch('DELETE', '/v1/measurements/'+identity, self.headers, {})
            self.assertEqual((self.agent.state_dir/'routes.json').read_bytes(), before)
        finally: origin.close()

    async def test_no_return_traffic_is_observed_per_active_session(self):
        route=relay.RelayRoute({**self.body,'id':'test'})
        route.tcp_waiting['test']=__import__('time').monotonic()-6
        diagnostics=route.status()['diagnostics']
        self.assertEqual(diagnostics['return_state'],'no_return')
        self.assertEqual(diagnostics['no_return_sessions'],1)
        self.assertEqual(route.errors,0)
        route.tcp_waiting.clear()
        self.assertEqual(route.status()['diagnostics']['return_state'],'idle')

    async def test_auth_rotation_revokes_old_token_without_stopping_routes(self):
        with self.assertRaises(relay.RelayError) as error: await self.agent.dispatch('GET', '/v1/status', {}, {})
        self.assertEqual(error.exception.status, 401)
        result = await self.agent.dispatch('PUT', '/v1/routes/test', self.headers, self.body)
        self.assertEqual(result['item']['state'], 'listening')
        path = self.agent.config_dir / 'config.json'
        value = json.loads(path.read_text())
        value['token_sha256'] = hashlib.sha256(b'replacement').hexdigest()
        relay.atomic_json(path, value)
        with self.assertRaises(relay.RelayError): await self.agent.dispatch('GET', '/v1/status', self.headers, {})
        status = await self.agent.dispatch('GET', '/v1/status', {'authorization': 'Bearer replacement'}, {})
        self.assertEqual(status['routes'], 1)
        self.assertNotIn('token_sha256', status)

    async def test_revisions_idempotency_conflicts_delete_and_restore(self):
        result = await self.agent.dispatch('PUT', '/v1/routes/test', self.headers, self.body)
        self.assertEqual(result['revision'], 1)
        repeated = await self.agent.dispatch('PUT', '/v1/routes/test', self.headers, self.body)
        self.assertEqual(repeated['revision'], 1)
        with self.assertRaises(relay.RelayError) as error:
            await self.agent.dispatch('PUT', '/v1/routes/other', self.headers, self.body)
        self.assertEqual(error.exception.status, 409)
        restored = relay.Agent(self.agent.config_dir, self.agent.state_dir, '127.0.0.1')
        await self.agent.routes['test'].close()
        self.agent.routes.clear()
        await restored.restore()
        self.agent = restored
        self.assertEqual(self.agent.revision, 1)
        self.assertIn('test', self.agent.routes)
        fresh = {**self.headers, 'if-match': '1'}
        removed = await self.agent.dispatch('DELETE', '/v1/routes/test', fresh, {})
        self.assertEqual(removed['revision'], 2)
        self.assertEqual(await self.agent.dispatch('DELETE', '/v1/routes/test', fresh, {}), removed)
        self.assertEqual(json.loads((self.agent.state_dir / 'routes.json').read_text())['items'], [])

    async def test_persistence_failure_releases_listener_and_preserves_revision(self):
        with patch.object(relay, 'atomic_json', side_effect=OSError('disk full')):
            with self.assertRaises(OSError): await self.agent.dispatch('PUT', '/v1/routes/test', self.headers, self.body)
        self.assertEqual(self.agent.revision, 0)
        self.assertEqual(self.agent.routes, {})
        with socket.socket() as probe: probe.bind(('127.0.0.1', self.body['listen_port']))

    async def test_real_tls_http_api_rejects_unauthorized_and_accepts_authenticated_status(self):
        openssl = shutil.which('openssl') or 'D:/Git/usr/bin/openssl.exe'
        if not Path(openssl).is_file(): self.skipTest('OpenSSL is required for TLS integration')
        root = self.agent.config_dir
        subprocess.run([openssl, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
            '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1',
            '-keyout', str(root/'key'), '-out', str(root/'cert')], check=True, capture_output=True)
        server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_context.load_cert_chain(root/'cert', root/'key')
        client_context = ssl.create_default_context(cafile=str(root/'cert'))
        self.agent.api_context = server_context
        server = await asyncio.start_server(self.agent.http_client, '127.0.0.1', 0)
        async def request(auth=''):
            reader, writer = await asyncio.open_connection('127.0.0.1', server.sockets[0].getsockname()[1], ssl=client_context)
            writer.write(('GET /v1/status HTTP/1.1\r\nHost: localhost\r\n'+auth+'\r\n').encode()); await writer.drain()
            result = await reader.read()
            writer.close(); await writer.wait_closed()
            return result
        try:
            self.assertIn(b'HTTP/1.1 401', await request())
            response = await request('Authorization: Bearer '+self.token+'\r\n')
            self.assertIn(b'HTTP/1.1 200', response)
            self.assertEqual(json.loads(response.split(b'\r\n\r\n')[1])['api_version'], 1)
            self.assertNotIn(self.token.encode(), response)
        finally:
            server.close(); await server.wait_closed()

    async def test_real_tcp_roundtrip_supports_half_close_and_counters(self):
        async def echo(reader, writer):
            data = await reader.read()
            writer.write(b'response:'+data)
            await writer.drain()
            writer.close()
        origin = await asyncio.start_server(echo, '127.0.0.1', 0)
        route = relay.RelayRoute({**self.body, 'id': 'tcp', 'target_ip': '127.0.0.1', 'target_port': origin.sockets[0].getsockname()[1]}, '127.0.0.1')
        await route.start()
        try:
            reader, writer = await asyncio.open_connection('127.0.0.1', self.body['listen_port'])
            writer.write(b'payload'); await writer.drain(); writer.write_eof()
            self.assertEqual(await asyncio.wait_for(reader.read(), 3), b'response:payload')
            writer.close(); await writer.wait_closed()
            self.assertEqual(route.sent, 7)
            self.assertEqual(route.received, 16)
        finally:
            await route.close(); origin.close(); await origin.wait_closed()
        # POSIX restarts must restore a TCP listener after real traffic/TIME_WAIT.
        if sys.platform != 'win32':
            replacement = relay.RelayRoute(route.config, '127.0.0.1')
            await replacement.start()
            await replacement.close()

    @unittest.skipIf(sys.platform == 'win32', 'Linux dual-stack acceptance; Windows loopback policy differs')
    async def test_dual_stack_tcp_and_udp_accept_ipv6_and_ipv4_clients(self):
        if not addresses.dual_stack_available():self.skipTest('Dual stack unavailable')
        async def echo(reader, writer):
            writer.write(await reader.read(1024));await writer.drain();writer.close()
        class Echo(asyncio.DatagramProtocol):
            def connection_made(self, transport):self.transport=transport
            def datagram_received(self, data, peer):self.transport.sendto(data,peer)
        loop=asyncio.get_running_loop()
        origin=await asyncio.start_server(echo,'127.0.0.1',0)
        udp,_=await loop.create_datagram_endpoint(Echo,local_addr=('127.0.0.1',0))
        tcp=relay.RelayRoute({**self.body,'id':'tcp','target_ip':'127.0.0.1','target_port':origin.sockets[0].getsockname()[1]},'::')
        datagram=relay.RelayRoute({**self.body,'id':'udp','transport':'udp','target_ip':'127.0.0.1','target_port':udp.get_extra_info('sockname')[1]},'::')
        await tcp.start();await datagram.start()
        try:
            for host,family in (('::1',socket.AF_INET6),('127.0.0.1',socket.AF_INET)):
                reader,writer=await asyncio.open_connection(host,self.body['listen_port'])
                writer.write(b'tcp-check');await writer.drain()
                self.assertEqual(await asyncio.wait_for(reader.read(1024),3),b'tcp-check')
                writer.close();await writer.wait_closed()
                with socket.socket(family,socket.SOCK_DGRAM) as sock:
                    sock.setblocking(False);sock.bind((host,0))
                    await loop.sock_sendto(sock,b'udp-check',(host,self.body['listen_port']))
                    self.assertEqual(await asyncio.wait_for(loop.sock_recv(sock,1024),3),b'udp-check')
        finally:
            await tcp.close();await datagram.close();origin.close();await origin.wait_closed();udp.close()

    async def test_udp_clients_keep_independent_reply_paths_and_first_packet_bursts(self):
        class Echo(asyncio.DatagramProtocol):
            def connection_made(self, transport): self.transport = transport
            def datagram_received(self, data, addr): self.transport.sendto(data, addr)
        loop = asyncio.get_running_loop()
        origin, _ = await loop.create_datagram_endpoint(Echo, local_addr=('127.0.0.1', 0))
        route = relay.RelayRoute({**self.body, 'id': 'udp', 'transport': 'udp', 'target_ip': '127.0.0.1', 'target_port': origin.get_extra_info('sockname')[1]}, '127.0.0.1')
        await route.start()
        allocated = route.buffer_budget.used - route.receive_buffer_bytes
        clients = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(2)]
        try:
            for index, sock in enumerate(clients):
                sock.setblocking(False); sock.bind(('127.0.0.1', 0))
                for packet in (b'first', b'second'): await loop.sock_sendto(sock, bytes([index])+packet, ('127.0.0.1', self.body['listen_port']))
            for index, sock in enumerate(clients):
                replies = [await asyncio.wait_for(loop.sock_recv(sock, 1024), 3) for _ in range(2)]
                self.assertEqual(set(replies), {bytes([index])+b'first', bytes([index])+b'second'})
            self.assertEqual(len(route.sessions), 2)
            self.assertEqual(route.status()['diagnostics']['sent_packets'], 4)
            self.assertEqual(route.status()['diagnostics']['received_packets'], 4)
            self.assertEqual(route.status()['diagnostics']['dropped_packets'], 0)
            listener = route.transport.get_extra_info('socket')
            self.assertEqual(route.receive_buffer_bytes, listener.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF))
            self.assertGreater(route.buffer_budget.used, allocated + route.receive_buffer_bytes)
            self.assertLessEqual(route.buffer_budget.used, route.buffer_budget.limit)
        finally:
            for sock in clients: sock.close()
            await route.close(); origin.close(); await asyncio.sleep(0)
        self.assertEqual(route.buffer_budget.used, allocated)


if __name__ == '__main__': unittest.main()
