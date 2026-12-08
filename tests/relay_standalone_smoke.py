"""Linux root smoke test in isolated mount/network/PID namespaces; no host install."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import ssl
import socket
import socketserver
import subprocess
import sys
import tarfile
import tempfile
import time
import threading
from urllib.request import Request, urlopen


def run(*command, **kwargs):
    result = subprocess.run(command, capture_output=True, text=True, **kwargs)
    if result.returncode:
        print(result.stderr[-2000:], file=sys.stderr)
        log = Path('/var/log/relay-test.log')
        if log.exists(): print(log.read_text()[-2500:], file=sys.stderr)
        result.check_returncode()
    return result


def inside(source, sandbox, api_port=None, occupy_default=False):
    os.umask(0o022)
    expected_port = api_port or (9444 if occupy_default else 9443)
    sandbox.chmod(0o755)
    run('mount', '--make-rprivate', '/')
    for name in ('usr', 'dev', 'etc/ssl'):
        destination = sandbox / name
        destination.mkdir(parents=True, exist_ok=True)
        run('mount', '--bind', '/' + name, str(destination))
        run('mount', '-o', 'remount,bind,ro', str(destination))
    local = sandbox / 'local'
    local.mkdir()
    run('mount', '--bind', str(local), str(sandbox / 'usr/local'))
    for name in ('bin', 'sbin', 'lib', 'lib64'):
        if Path('/' + name).exists(): (sandbox / name).symlink_to('usr/' + name)
    for name in ('tmp', 'run', 'var/log', 'var/lib', 'etc/systemd/system', 'proc', 'qa/bin'):
        (sandbox / name).mkdir(parents=True, exist_ok=True)
    (sandbox / 'tmp').chmod(0o1777)
    run('mount', '-t', 'proc', 'proc', str(sandbox / 'proc'))
    # Private mount-only tuning fixture; real kernel cap is prepared by disposable CI.
    fake_core = sandbox/'qa/core'; fake_core.mkdir(parents=True)
    (fake_core/'rmem_max').write_text('212992\n')
    run('mount','--bind',str(fake_core),str(sandbox/'proc/sys/net/core'))
    shutil.copy('/etc/os-release', sandbox / 'etc/os-release')
    for name, value in {'passwd': 'root:x:0:0:root:/root:/bin/bash\n', 'group': 'root:x:0:\n',
                        'shadow': 'root:*:20000:0:99999:7:::\n', 'gshadow': 'root:*::\n'}.items():
        (sandbox / 'etc' / name).write_text(value)
    staged = sandbox / 'qa/source'
    for name in ('install.sh', 'scripts/install-agent.sh',
                 'protocol-images/relay-agent/install.sh', 'protocol-images/relay-agent/agent.py',
                 'protocol-images/relay-agent/credentials.py', 'protocol-images/relay-agent/addresses.py', 'protocol-images/relay-agent/uninstall.sh', 'protocol-images/relay-agent/update.py'):
        target = staged / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source / name, target)
    selector = (source / 'editions.json').exists()
    if selector: shutil.copyfile(source / 'editions.json', staged / 'editions.json')
    shutil.copyfile(source / 'protocol-images/relay-agent/manifest.json', staged / 'protocol-images/relay-agent/manifest.json')
    light = source / 'light'
    if light.exists(): shutil.copytree(light, sandbox / 'qa/light')
    with tarfile.open(sandbox / 'qa/source.tar.gz', 'w:gz') as archive:
        archive.add(staged, arcname='relay-service-installer')
    # Bootstrap downloads are deterministic fixtures; HTTPS health probes use real curl.
    (sandbox / 'qa/bin/curl').write_text('''#!/usr/bin/env bash
set -eu
case "${*: -1}" in
  https://raw.githubusercontent.com/*/scripts/install-panel.sh)
    while [[ "$1" != --output ]]; do shift; done
    printf '#!/bin/sh\\nprintf "%%s|%%s\\n" "$VPS_CONTROL_BRANCH" "$*" > /qa/panel-route\\n' > "$2" ;;
  https://raw.githubusercontent.com/*/scripts/install-agent.sh)
    while [[ "$1" != --output ]]; do shift; done
    cp /qa/source/scripts/install-agent.sh "$2" ;;
  https://github.com/*/archive/*.tar.gz)
    while [[ "$1" != --output ]]; do shift; done
    cp /qa/source.tar.gz "$2" ;;
  https://api.ipify.org) printf '8.8.8.8' ;;
  *) exec /usr/bin/curl "$@" ;;
esac
''')
    (sandbox / 'qa/bin/apt-get').write_text('#!/bin/sh\necho "Unexpected dependency installation" >&2\nexit 99\n')
    (sandbox / 'qa/bin/ufw').write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> /qa/ufw-calls\n')
    (sandbox / 'qa/bin/systemctl').write_text('''#!/usr/bin/python3
import grp, os, pwd, signal, subprocess, sys, time
from pathlib import Path
pid = Path('/run/relay-test.pid')
if sys.argv[1] == 'is-active': sys.exit(0 if pid.exists() else 3)
if sys.argv[1] in ('restart', 'disable'):
    if pid.exists():
        try: os.kill(int(pid.read_text()), signal.SIGTERM)
        except ProcessLookupError: pass
        time.sleep(0.3)
        pid.unlink()
    if sys.argv[1] == 'restart':
        user = pwd.getpwnam('vps-relay')
        def identity(): os.setgroups([]); os.setgid(user.pw_gid); os.setuid(user.pw_uid)
        with open('/var/log/relay-test.log', 'a') as log:
            process = subprocess.Popen(['/usr/bin/python3', '/usr/local/lib/vps-control-relay-agent/agent.py'],
                stdout=log, stderr=log, preexec_fn=identity, start_new_session=True)
        pid.write_text(str(process.pid))
''')
    for path in (sandbox / 'qa/bin').iterdir(): path.chmod(0o755)
    run('ip', 'link', 'set', 'lo', 'up')
    run('ip', 'link', 'add', 'qa0', 'type', 'dummy')
    run('ip', 'addr', 'add', '8.8.4.4/32', 'dev', 'qa0')
    run('ip', '-6', 'addr', 'add', '2606:4700::1111/128', 'dev', 'qa0', 'nodad')
    run('ip', 'link', 'set', 'qa0', 'up')
    (sandbox/'etc/caddy').mkdir()
    (sandbox/'etc/hosts').write_text('127.0.0.1 localhost\n::1 localhost\n8.8.8.8 manual.example edge.example relay.example changed.example\n')
    (sandbox/'etc/caddy/Caddyfile').write_text('relay.example {\n respond "ok"\n}\n')
    os.chroot(sandbox)
    os.chdir('/')
    os.environ['PATH'] = '/qa/bin:/usr/sbin:/usr/bin:/sbin:/bin'
    import socket
    blocker = None
    if occupy_default:
        blocker = socket.socket(); blocker.bind(('0.0.0.0', 9443)); blocker.listen()
    bootstrap = '/qa/source/install.sh'
    for edition in (('light', 'pro') if selector else ()):
        run('bash', bootstrap, '--edition', edition, '--domain', 'panel.example.com')
        assert Path('/qa/panel-route').read_text().strip() == edition + '|--domain panel.example.com'
    arguments = ['--edition', 'agent'] if selector else []
    bad = subprocess.run(['bash', bootstrap, *arguments, '--public-ip', '127.0.0.1'],
                         capture_output=True, text=True)
    assert bad.returncode != 0 and not Path('/etc/vps-control-relay-agent').exists()
    bad_domain = subprocess.run(['bash', bootstrap, *arguments, '--domain', 'https://invalid.example'],capture_output=True,text=True)
    assert bad_domain.returncode != 0 and not Path('/etc/vps-control-relay-agent').exists()
    result = run('bash', bootstrap, *arguments, '--domain', 'manual.example', '--cdn-domain', 'edge.example', *(['--api-port', str(api_port)] if api_port else []))
    config_root = Path('/etc/vps-control-relay-agent')
    udp_tuning = Path('/etc/sysctl.d/90-vps-control-relay-agent.conf')
    assert 'net.core.rmem_max=1048576' in udp_tuning.read_text()
    assert Path('/proc/sys/net/core/rmem_max').read_text().strip() == '1048576'
    config = json.loads((config_root / 'config.json').read_text())
    connection = json.loads(run('python3', '/usr/local/lib/vps-control-relay-agent/credentials.py').stdout)
    assert connection['agent_url'] == f'https://8.8.8.8:{expected_port}'
    assert '8.8.4.4' in connection['addresses']['ipv4']
    assert connection['addresses']['ipv6'] == ['2606:4700::1111']
    # The isolated network has no public DNS/Internet. Local hosts are not public DNS proof.
    assert connection['addresses']['domains'] == []
    assert connection['addresses']['cdn_domains'] == []
    checks = json.loads((config_root/'addresses.json').read_text())['domain_checks']
    assert {'manual.example', 'edge.example'} == {item['domain'] for item in checks}
    assert all(item['state'] == 'unresolved' for item in checks)
    assert config['api_port'] == expected_port
    if blocker: assert blocker.getsockname()[1] == 9443
    assert connection['token'] in result.stdout
    assert connection['certificate_sha256'] == hashlib.sha256(ssl.PEM_cert_to_DER_cert((config_root / 'server.crt').read_text())).hexdigest()
    assert config['token_sha256'] == hashlib.sha256(connection['token'].encode()).hexdigest()
    firewall = Path('/qa/ufw-calls').read_text()
    assert all(rule in firewall for rule in (f'{expected_port}/tcp', '20000:20999/tcp', '20000:20999/udp'))
    assert (config_root / 'token').stat().st_mode & 0o777 == 0o600
    assert (config_root / 'server.key').stat().st_mode & 0o777 == 0o640
    context = ssl.create_default_context(cafile=str(config_root / 'server.crt'))
    request = Request(f'https://127.0.0.1:{expected_port}/v1/status', headers={'Authorization': 'Bearer ' + connection['token']})
    with urlopen(request, context=context, timeout=5) as response: assert response.status == 200
    ipv6_context = ssl.create_default_context(cafile=str(config_root / 'server.crt'))
    ipv6_context.check_hostname = False
    ipv6_request = Request(f'https://[::1]:{expected_port}/v1/status', headers={'Authorization': 'Bearer ' + connection['token']})
    with urlopen(ipv6_request, context=ipv6_context, timeout=5) as response:
        advertised = json.load(response)
        assert advertised['client_address_families'] == ['ipv4', 'ipv6']
        assert advertised['addresses'] == connection['addresses']
    from urllib.error import HTTPError
    try: urlopen(f'https://127.0.0.1:{expected_port}/v1/status', context=context, timeout=5)
    except HTTPError as error: assert error.code == 401
    else: raise AssertionError('Unauthenticated request was accepted')
    route = {'transport': 'tcp', 'listen_port': 20001, 'target_ip': '1.1.1.1', 'target_port': 443}
    # Real pairing over TLS, using public addresses confined to this network
    # namespace. Neither the host's interfaces nor its routes are changed.
    from http.client import HTTPSConnection
    run('ip', 'addr', 'add', '1.1.1.1/32', 'dev', 'lo')
    def pair(origin):
        client = HTTPSConnection('127.0.0.1', expected_port, context=context, timeout=5, source_address=('1.1.1.1', 0))
        try:
            client.request('PUT', '/v1/controller', json.dumps({'origin_ip': origin}),
                           {'Authorization': 'Bearer '+connection['token'], 'Content-Type': 'application/json'})
            response = client.getresponse(); response.read(); return response.status
        finally: client.close()
    assert pair('8.8.8.8') == 403
    assert pair('1.1.1.1') == 200
    assert pair('1.1.1.1') == 200
    class Echo(socketserver.BaseRequestHandler):
        def handle(self):
            try:
                while data := self.request.recv(65536): self.request.sendall(data)
            except OSError: pass
    origin = socketserver.ThreadingTCPServer(('1.1.1.1', 443), Echo)
    origin.daemon_threads = True
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    denied = HTTPSConnection('127.0.0.1', expected_port, context=context, timeout=5, source_address=('8.8.4.4', 0))
    try:
        denied.connect()
    except (OSError, ssl.SSLError): pass
    else: raise AssertionError('Foreign control source reached TLS')
    finally: denied.close()
    create = Request(f'https://127.0.0.1:{expected_port}/v1/routes/smoke', data=json.dumps(route).encode(), method='PUT',
        headers={'Authorization': 'Bearer ' + connection['token'], 'If-Match': '0', 'Content-Type': 'application/json'})
    with urlopen(create, context=context, timeout=5) as response: assert response.status == 200
    def switch(enabled, identity):
        with urlopen(request, context=context, timeout=5) as response: current=json.load(response)
        command=Request(f'https://127.0.0.1:{expected_port}/v1/activation/'+identity,
                        data=json.dumps({'enabled':enabled}).encode(),method='PUT',
                        headers={'Authorization':'Bearer '+connection['token'],'If-Match':str(current['revision']),'Content-Type':'application/json'})
        with urlopen(command,context=context,timeout=8) as response: result=json.load(response)
        assert result['state']=='applied' and result['observed_enabled'] is enabled
    active=socket.create_connection(('127.0.0.1',20001),timeout=5)
    active.sendall(b'before'); assert active.recv(6)==b'before'
    switch(False,'a'*32)
    assert active.recv(1)==b'';active.close()
    try: socket.create_connection(('127.0.0.1',20001),timeout=2)
    except OSError: pass
    else: raise AssertionError('Disabled Agent still accepts client traffic')
    before = {name: (config_root / name).read_bytes() for name in ('token', 'server.crt', 'server.key')}
    state = Path('/var/lib/vps-control-relay-agent/routes.json')
    saved_routes = state.read_bytes()
    assert json.loads((config_root/'updates.json').read_text()) == {'enabled': True}
    (config_root/'updates.json').write_text('{"enabled":false}')
    run('bash', bootstrap, *arguments, '--public-ip', '8.8.8.8')
    assert all((config_root / name).read_bytes() == value for name, value in before.items())
    assert state.read_bytes() == saved_routes
    with urlopen(request,context=context,timeout=5) as response: assert json.load(response)['enabled'] is False
    switch(True,'b'*32)
    with socket.create_connection(('127.0.0.1',20001),timeout=5) as restored:
        restored.sendall(b'after');assert restored.recv(5)==b'after'
    saved_routes=state.read_bytes()
    Path('/etc/caddy/Caddyfile').write_text('changed.example {\n respond "ok"\n}\n')
    Path('/etc/hosts').write_text('127.0.0.1 localhost\n::1 localhost\n8.8.8.8 manual.example edge.example changed.example\n')
    transport_root = Path('/var/lib/vps-control')
    transport_root.mkdir(exist_ok=True)
    (transport_root/'network-endpoints.json').write_text(json.dumps({'cdn_domain':'configured-cdn.example','tls_relay_domains':['configured-tls.example']}))
    run('python3', '/usr/local/lib/vps-control-relay-agent/addresses.py')
    refreshed = json.loads(run('python3', '/usr/local/lib/vps-control-relay-agent/credentials.py').stdout)
    assert refreshed['addresses']['domains'] == []
    assert refreshed['addresses']['cdn_domains'] == []
    assert {item['domain'] for item in json.loads((config_root/'addresses.json').read_text())['domain_checks']} == {'manual.example', 'edge.example', 'configured-cdn.example', 'configured-tls.example'}
    assert refreshed['token'] == connection['token']
    with urlopen(request, context=context, timeout=5) as response: assert json.load(response)['routes'] == 1
    if Path('/qa/light').exists():
        Path('/etc/vps-control.env').write_text('PUBLIC_IP=8.8.8.8\n')
        result = run('bash', '/qa/light/protocol-images/relay-agent/install.sh')
        assert connection['token'] not in result.stdout + result.stderr
        assert all((config_root / name).read_bytes() == value for name, value in before.items())
        assert state.read_bytes() == saved_routes
        with urlopen(request, context=context, timeout=5) as response: assert json.load(response)['routes'] == 1
        Path('/etc/vps-control.env').unlink()
    assert not Path('/opt/vps-control').exists()
    origin.shutdown();origin.server_close()
    assert {path.name for path in Path('/etc/systemd/system').glob('*.service')} == {'vps-control-relay-agent.service', 'vps-control-relay-addresses.service', 'vps-control-relay-update.service', 'vps-control-relay-diagnostics.service'}
    assert json.loads((config_root/'updates.json').read_text()) == {'enabled': False}
    assert Path('/etc/systemd/system/vps-control-relay-update.timer').is_file()
    assert Path('/etc/systemd/system/vps-control-relay-addresses.timer').is_file()
    assert Path('/etc/systemd/system/vps-control-relay-diagnostics.timer').is_file()
    import pwd
    user = pwd.getpwnam('vps-relay')
    denied = subprocess.run(['python3', '/usr/local/lib/vps-control-relay-agent/credentials.py'],
        capture_output=True, text=True, user=user.pw_uid, group=user.pw_gid, extra_groups=[])
    assert denied.returncode != 0 and connection['token'] not in denied.stdout + denied.stderr
    changed = subprocess.run(['bash', bootstrap, *arguments, '--public-ip', '1.1.1.1'], capture_output=True, text=True)
    assert changed.returncode != 0 and all((config_root / name).read_bytes() == value for name, value in before.items())
    # A syntactically valid but broken runtime must roll back without losing routes or identity.
    installed_agent = Path('/usr/local/lib/vps-control-relay-agent/agent.py').read_bytes()
    tuning_before = udp_tuning.read_bytes()
    Path('/proc/sys/net/core/rmem_max').write_text('4194304\n')
    run('bash', bootstrap, *arguments, '--public-ip', '8.8.8.8')
    assert Path('/proc/sys/net/core/rmem_max').read_text().strip() == '4194304'
    assert udp_tuning.read_bytes() == tuning_before
    Path('/proc/sys/net/core/rmem_max').write_text('212992\n')
    broken = Path('/qa/broken-agent')
    shutil.copytree('/qa/source/protocol-images/relay-agent', broken)
    (broken/'agent.py').write_text('raise SystemExit("Synthetic startup failure")\n')
    rejected = subprocess.run(['bash', str(broken/'install.sh')], capture_output=True, text=True)
    assert rejected.returncode != 0
    assert Path('/proc/sys/net/core/rmem_max').read_text().strip() == '212992'
    assert udp_tuning.read_bytes() == tuning_before
    assert Path('/usr/local/lib/vps-control-relay-agent/agent.py').read_bytes() == installed_agent
    assert state.read_bytes() == saved_routes
    assert all((config_root / name).read_bytes() == value for name, value in before.items())
    with urlopen(request, context=context, timeout=5) as response:
        restored = json.load(response)
        assert restored['routes'] == 1 and restored['failed_routes'] == 0
    # Existing owner tuning is not overwritten, and failure before replacement does not restart.
    pid_before=Path('/run/relay-test.pid').read_bytes()
    udp_tuning.write_text('# Owner settings\nnet.core.rmem_max=262144\n')
    foreign=udp_tuning.read_bytes()
    rejected=subprocess.run(['bash',bootstrap,*arguments,'--public-ip','8.8.8.8'],capture_output=True,text=True)
    assert rejected.returncode != 0 and udp_tuning.read_bytes() == foreign
    assert Path('/run/relay-test.pid').read_bytes() == pid_before
    assert Path('/proc/sys/net/core/rmem_max').read_text().strip() == '212992'
    udp_tuning.write_bytes(tuning_before)
    run('systemctl', 'disable', 'vps-control-relay-agent.service')
    diagnostics = Path('/var/lib/vps-control-relay-agent/diagnostics')
    diagnostics.mkdir(exist_ok=True)
    expired = diagnostics/'relay-2000-01-01.jsonl'
    expired.write_text('{"event":"snapshot"}\n')
    run('python3', '/usr/local/lib/vps-control-relay-agent/agent.py', '--prune-diagnostics')
    assert not expired.exists() and not Path('/run/relay-test.pid').exists()
    print(json.dumps({'standalone_bootstrap': True, 'no_panel': True, 'tls_authenticated': True,
        'anonymous_rejected': True, 'root_only_credentials': True, 'reinstall_preserves_identity_and_routes': True,
        'invalid_and_changed_ip_rejected': True, 'secrets_printed_only_on_success': True}))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('source', type=Path)
    parser.add_argument('--inside', type=Path)
    parser.add_argument('--api-port', type=int)
    parser.add_argument('--occupy-default', action='store_true')
    options = parser.parse_args()
    if options.inside:
        inside(options.source.resolve(), options.inside.resolve(), options.api_port, options.occupy_default)
    else:
        if os.geteuid() != 0: raise SystemExit('Run as root; this test uses isolated namespaces')
        with tempfile.TemporaryDirectory(prefix='relay-clean-smoke-') as folder:
            result = subprocess.run(['unshare', '--mount', '--net', '--pid', '--fork',
                'python3', str(Path(__file__).resolve()), str(options.source.resolve()), '--inside', folder,
                *(['--api-port', str(options.api_port)] if options.api_port else []),
                *(['--occupy-default'] if options.occupy_default else [])],
                capture_output=True, text=True, timeout=90)
            if result.returncode:
                # Never print captured installer output: it can contain a generated token.
                print(result.stderr[-4000:], file=sys.stderr)
                raise SystemExit(result.returncode)
            print(result.stdout.strip())
