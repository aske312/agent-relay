import ast
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
from pathlib import Path
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import urllib.request
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('private_update', ROOT/'protocol-images/relay-agent/update.py')
update = importlib.util.module_from_spec(spec)
spec.loader.exec_module(update)


class PrivateRepositoryTests(unittest.TestCase):
    def test_version_is_visible_and_commands_use_fenced_blocks(self):
        version=json.loads((ROOT/'protocol-images/relay-agent/manifest.json').read_text())['version']
        readme=(ROOT/'README.md').read_text(encoding='utf-8')
        self.assertIn('['+version+'](protocol-images/relay-agent/manifest.json)',readme)
        prose=re.sub(r'```bash\n.*?```','',readme,flags=re.S)
        self.assertIsNone(re.search(r'`(?:sudo |python3 |bash |git |systemctl )',prose))
        bash='C:/Program Files/Git/bin/bash.exe' if os.name=='nt' else shutil.which('bash')
        if not bash or not Path(bash).exists(): self.skipTest('Requires Bash')
        for name in ('install.sh','scripts/install-agent.sh'):
            result=subprocess.run([bash,str(ROOT/name),'--version'],env={**os.environ,'VPS_CONTROL_BRANCH':'agent'},capture_output=True,text=True)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual(result.stdout.strip(),version)

    def test_documentation_is_bilingual_and_stays_within_this_product(self):
        paths = [ROOT/'README.md', *(ROOT/'protocol-images/relay-agent').glob('*.md')]
        for path in paths:
            text = path.read_text(encoding='utf-8')
            with self.subTest(path=path.name):
                self.assertIn('## RU', text)
                self.assertIn('## EN', text)
                # The public README may link static badges and this product's
                # releases; unrelated hosts and operational URLs remain banned.
                for url in re.findall(r'https?://[^\s)<>]+', text):
                    parsed = urlsplit(url)
                    badge = (parsed.scheme == 'https' and parsed.netloc == 'img.shields.io'
                             and parsed.path.startswith('/badge/'))
                    own_releases = url == 'https://github.com/aske312/agent-relay/releases'
                    self.assertTrue(path == ROOT/'README.md' and (badge or own_releases), url)
                    text = text.replace(url, '')
                self.assertIsNone(re.search(r'https?://|git@|\bPRO\b|\bLight\b', text, re.I))

    def test_bootstrap_selects_agent_channels_and_exports_them(self):
        bash = str(Path('C:/Program Files/Git/bin/bash.exe')) if os.name == 'nt' else shutil.which('bash')
        if not bash or not Path(bash).exists(): self.skipTest('Requires Bash')
        runtime = ROOT/'.runtime'; runtime.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=runtime) as folder:
            # The fixture owns its source branch; do not inherit an arbitrary
            # feature branch from the developer's surrounding worktree.
            subprocess.run(['git', 'init', '--quiet', '-b', 'test-agent', folder], check=True)
            script = Path(folder)/'channel.sh'
            manifest = Path(folder)/'protocol-images/relay-agent/manifest.json'
            manifest.parent.mkdir(parents=True)
            shutil.copyfile(ROOT/'protocol-images/relay-agent/manifest.json',manifest)
            prefix = (ROOT/'install.sh').read_text().split('WORK_DIR=""', 1)[0]
            script.write_text(prefix+'printf "%s|%s\\n" "$BRANCH" "$VPS_CONTROL_BRANCH"\n', newline='\n')
            detected = subprocess.check_output(['git', 'branch', '--show-current'], cwd=folder, text=True).strip()
            for value, expected in [('agent','agent'), ('test-agent','test-agent'), ('pro','agent'), ('test-pro','test-agent'), ('',detected)]:
                env = {**os.environ, 'VPS_CONTROL_BRANCH':value}
                result = subprocess.run([bash,str(script)],env=env,capture_output=True,text=True)
                self.assertEqual(result.returncode,0,result.stderr)
                self.assertEqual(result.stdout.strip(),expected+'|'+expected)
            result = subprocess.run([bash,str(script)],env={**os.environ,'VPS_CONTROL_BRANCH':'invalid'},capture_output=True,text=True)
            self.assertEqual(result.returncode,2)

    def test_installer_checks_python_before_mutation(self):
        for name, first_mutation in [('protocol-images/relay-agent/install.sh', 'mkdir -p /run/lock'), ('install.sh', 'apt-get -o'), ('scripts/install-agent.sh', 'apt-get -o')]:
            source = (ROOT/name).read_text()
            guard = source.split("<<'PY_RUNTIME'\n", 1)[1].split('\nPY_RUNTIME', 1)[0]
            self.assertLess(source.index("<<'PY_RUNTIME'"), source.index(first_mutation))
            for version in [(3, 10), (3, 11), (3, 12)]:
                with patch.object(sys, 'version_info', version):
                    if version < (3, 11):
                        with self.assertRaisesRegex(SystemExit, 'Python 3.11'): exec(guard, {})
                    else:
                        exec(guard, {})

    def test_api_download_uses_scoped_authorization_and_binary_accept(self):
        response = io.BytesIO(b'archive')
        opener = SimpleNamespace(open=lambda request, timeout: response)
        with patch.object(update, 'github_token', return_value='synthetic_private_credential'), patch.object(update.urllib.request, 'build_opener', return_value=opener) as factory:
            seen = []
            opener.open = lambda request, timeout: (seen.append(request), response)[1]
            self.assertEqual(update.fetch(update.API_PREFIX+'releases/assets/123', 1024), b'archive')
            self.assertEqual(seen[0].get_header('Authorization'), 'Bearer synthetic_private_credential')
            self.assertEqual(seen[0].get_header('Accept'), 'application/octet-stream')
            factory.assert_called_once()
            with self.assertRaises(ValueError): update.fetch('https://example.com/archive', 1024)

    def test_cross_host_redirect_strips_token_and_rejects_plain_http(self):
        handler = update.ReleaseRedirect()
        request = urllib.request.Request(update.API_PREFIX+'releases/assets/123', headers={'Authorization':'Bearer synthetic'})
        redirected = handler.redirect_request(request, None, 302, 'Found', {}, 'https://release-assets.githubusercontent.com/package')
        self.assertIsNone(redirected.get_header('Authorization'))
        with self.assertRaises(ValueError): handler.redirect_request(request, None, 302, 'Found', {}, 'http://example.com/package')

    def test_credentials_require_private_root_owned_regular_file(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(update, 'ROOT', Path(folder)):
            self.assertEqual(update.github_token(), '')
            path = Path(folder)/'github-token'; path.write_text('synthetic_private_credential\n')
            good = SimpleNamespace(st_mode=stat.S_IFREG|0o600,st_size=29,st_uid=0)
            with patch.object(update.os, 'fstat', return_value=good): self.assertEqual(update.github_token(), 'synthetic_private_credential')
            for mode, uid in [(stat.S_IFREG|0o644, 0), (stat.S_IFREG|0o600, 1000), (stat.S_IFIFO|0o600, 0)]:
                with patch.object(update.os, 'fstat', return_value=SimpleNamespace(st_mode=mode,st_uid=uid,st_size=29)), self.assertRaises(ValueError): update.github_token()
            if os.name == 'posix':
                path.unlink(); path.symlink_to(Path(folder)/'missing')
                with self.assertRaises(OSError): update.github_token()

    def test_optional_runtime_version_and_hashes_match_dependency_inventory(self):
        inventory = json.loads((ROOT/'dependencies.json').read_text())
        tree = ast.parse((ROOT/'protocol-images/relay-agent/agent.py').read_text())
        native = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == 'PrivateTransport')
        values = {node.targets[0].id:ast.literal_eval(node.value) for node in native.body if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)}
        self.assertEqual(inventory['optional_runtime']['sing-box']['version'], values['VERSION'])
        self.assertEqual(inventory['optional_runtime']['sing-box']['archive_sha256'], values['DIGESTS'])
        self.assertEqual(inventory['pip_packages'], [])


if __name__ == '__main__': unittest.main()
