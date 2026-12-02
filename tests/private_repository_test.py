import ast
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('private_update', ROOT/'protocol-images/relay-agent/update.py')
update = importlib.util.module_from_spec(spec)
spec.loader.exec_module(update)


class PrivateRepositoryTests(unittest.TestCase):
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
