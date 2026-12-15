"""Exercise signed controller updates and fail closed before root installation."""
import base64
import gzip
from contextlib import ExitStack
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch, MagicMock
import os
from delivery_http import controller

SOURCE = Path(__file__).resolve().parents[1]/'protocol-images/relay-agent'
spec = importlib.util.spec_from_file_location('panel_updates', SOURCE/'update.py')
updates = importlib.util.module_from_spec(spec)
spec.loader.exec_module(updates)


@unittest.skipUnless(shutil.which('openssl'), 'OpenSSL required')
class PanelDeliveryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.temp.name)
        cls.key = cls.root/'signing.pem'
        subprocess.run(['openssl', 'genpkey', '-algorithm', 'ED25519', '-out', str(cls.key)], check=True, capture_output=True)
        cls.public = subprocess.check_output(['openssl', 'pkey', '-in', str(cls.key), '-pubout'])

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def envelope(self, metadata):
        path = self.root/'metadata'
        raw = json.dumps(metadata).encode()
        path.write_bytes(raw)
        signature = subprocess.check_output(['openssl', 'pkeyutl', '-sign', '-rawin', '-inkey', str(self.key), '-in', str(path)])
        return {'metadata': base64.b64encode(raw).decode(), 'signature': base64.b64encode(signature).decode()}

    def metadata(self, **changes):
        return {'version': '9.0.0', 'release_version': 'v9.0.0', 'channel': 'production',
                'digest': 'sha256:'+hashlib.sha256(b'package').hexdigest(),
                'commit': 'a'*40, 'tree': 'b'*40, **changes}

    def test_signature_tampering_wrong_channel_and_untrusted_key_are_rejected(self):
        value = self.metadata()
        signed = self.envelope(value)
        with patch.object(updates, 'PUBLIC_KEY', self.public):
            self.assertEqual(updates.signed_metadata(signed, 'stable'), value)
            with self.assertRaises(ValueError): updates.signed_metadata(signed, 'test')
            modified = {**signed, 'metadata': base64.b64encode(json.dumps({**value, 'version': '99.0.0'}).encode()).decode()}
            with self.assertRaises(subprocess.CalledProcessError): updates.signed_metadata(modified, 'stable')
        with self.assertRaises(subprocess.CalledProcessError): updates.signed_metadata(signed, 'stable')

    def run_worker(self, root, metadata, signed, data=b'package', enabled=True):
        with ExitStack() as stack:
            (root/'updates.json').write_text(json.dumps({'enabled': enabled}))
            (root/'config.json').write_text('{}')
            source = {'url': 'https://controller.example/relay-agent/releases', 'host_id': 'c'*32, 'credential': 'd'*64}
            (root/'update-source.json').write_text(json.dumps(source))
            stack.enter_context(patch.object(updates, 'ROOT', root))
            stack.enter_context(patch.object(updates, 'STATE', root))
            stack.enter_context(patch.object(updates, 'PUBLIC_KEY', self.public))
            stack.enter_context(patch.object(updates.os, 'geteuid', return_value=0, create=True))
            stack.enter_context(patch.object(updates.os, 'chown', create=True))
            stack.enter_context(patch.object(updates, 'open', side_effect=lambda path, *args, **kw:
                open(root/'lock' if str(path).startswith('/run/lock/') else path, *args, **kw), create=True))
            stack.enter_context(patch.dict(sys.modules, {'fcntl': SimpleNamespace(flock=lambda *_:None, LOCK_EX=2, LOCK_NB=4)}))
            network = stack.enter_context(patch.object(updates, 'panel_fetch', return_value=json.dumps(signed).encode()))
            download = stack.enter_context(patch.object(updates, 'panel_archive', return_value=data))
            public = stack.enter_context(patch.object(updates, 'fetch', side_effect=AssertionError('Public fallback forbidden')))
            def unpack(archive, stage, selected):
                (stage/'manifest.json').write_text(json.dumps({'version': metadata['version'],
                    'release_version': metadata['release_version'], 'build_commit': metadata['commit'],
                    'application_tree': metadata['tree']}))
            stack.enter_context(patch.object(updates, 'unpack', side_effect=unpack))
            real_run = subprocess.run
            installs = []
            def run(command, **kwargs):
                if command[0] == 'bash':
                    installs.append(command)
                    return SimpleNamespace(returncode=0)
                return real_run(command, **kwargs)
            stack.enter_context(patch.object(updates.subprocess, 'run', side_effect=run))
            try: updates.main()
            except SystemExit: pass
            return installs, network.call_count+download.call_count, public.call_count

    def test_daily_worker_installs_only_signed_matching_package_and_preserves_settings(self):
        value = self.metadata()
        signed = self.envelope(value)
        for data, accepted in [(b'package', True), (b'tampered', False)]:
            with tempfile.TemporaryDirectory() as name:
                root = Path(name)
                installs, calls, public = self.run_worker(root, value, signed, data)
                self.assertEqual(len(installs), int(accepted))
                self.assertEqual(public, 0)
                self.assertTrue(json.loads((root/'updates.json').read_text())['enabled'])
                self.assertEqual(json.loads((root/'update-status.json').read_text())['state'], 'updated' if accepted else 'failed')
        with tempfile.TemporaryDirectory() as name:
            installs, calls, public = self.run_worker(Path(name), value, signed, enabled=False)
            self.assertEqual((installs, calls, public), ([], 0, 0))

    def test_invalid_signature_never_reaches_root_installer(self):
        value = self.metadata()
        signed = {**self.envelope(value), 'signature': base64.b64encode(b'x'*64).decode()}
        with tempfile.TemporaryDirectory() as name:
            installs, calls, public = self.run_worker(Path(name), value, signed)
            self.assertEqual((installs, calls, public), ([], 1, 0))

    def test_signed_downgrade_and_already_installed_package_do_not_run_installer(self):
        value = self.metadata(version='0.0.1', release_version='v0.0.1')
        with tempfile.TemporaryDirectory() as name:
            installs, calls, public = self.run_worker(Path(name), value, self.envelope(value))
            self.assertEqual((installs, calls, public), ([], 1, 0))
        value = self.metadata()
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            (root/'installed-release.json').write_text(json.dumps(value))
            installs, calls, public = self.run_worker(root, value, self.envelope(value))
            self.assertEqual((installs, calls, public), ([], 1, 0))
            self.assertEqual(json.loads((root/'update-status.json').read_text())['state'], 'current')

    def test_source_configuration_rejects_plaintext_credentials_urls_and_arbitrary_paths(self):
        valid = {'url':'https://controller.example/relay-agent/releases', 'host_id':'a'*32, 'credential':'b'*64}
        self.assertEqual(updates.validate_source(valid), valid)
        for url in ('http://controller.example/relay-agent/releases', 'https://user:pass@controller.example/relay-agent/releases',
                    valid['url']+'?token=secret', valid['url']+'/other', 'https://controller.example:444/relay-agent/releases'):
            with self.assertRaises(ValueError): updates.validate_source({**valid, 'url':url})
        with self.assertRaises(ValueError): updates.validate_source({**valid, 'command':'reboot'})
        with self.assertRaises(ValueError): updates.PanelRedirect().redirect_request(None, None, None, None, None, None)

    def test_release_order_keeps_channels_and_prevents_downgrades(self):
        self.assertLess(updates.release_order('v1.6.13-rc.2'), updates.release_order('v1.6.13-rc.10'))
        self.assertLess(updates.release_order('v1.6.13-rc.10'), updates.release_order('v1.6.13'))
        self.assertLess(updates.release_order('v1.6.13'), updates.release_order('v1.6.14-rc.1'))


class RangeDeliveryTests(unittest.TestCase):
    def readers(self):
        yield updates
        external = os.environ.get('RELAY_UPDATE_BASES_DIR')
        folder = Path(external) if external else SOURCE.parents[1]/'tests/fixtures/update-bases'
        seen = {hashlib.sha256((SOURCE/'update.py').read_bytes()).hexdigest()}
        for path in sorted(folder.glob('*.json' if external else '*.json.gz')):
            value = json.loads(path.read_bytes() if external else gzip.decompress(path.read_bytes()))
            body = base64.b64decode(value['update.py'])
            digest = hashlib.sha256(body).hexdigest()
            if digest in seen: continue
            seen.add(digest)
            with tempfile.TemporaryDirectory() as name:
                source = Path(name)/'update.py'; source.write_bytes(body)
                spec = importlib.util.spec_from_file_location('legacy_reader_'+digest, source)
                worker = importlib.util.module_from_spec(spec); spec.loader.exec_module(worker)
                yield worker

    def test_real_http_large_archives_work_with_current_and_legacy_full_and_range_readers(self):
        data = hashlib.shake_256(b'bounded controller download').digest(65536+53)
        digest = 'sha256:'+hashlib.sha256(data).hexdigest()
        for reader in self.readers():
            ranged = hasattr(reader, 'panel_archive')
            with self.subTest(reader=reader.__name__), controller(data, truncate_once=ranged) as (source, requests):
                if ranged:
                    result = reader.panel_archive(source, 'stable', digest)
                    self.assertEqual(requests[:2], ['bytes=0-8191', 'bytes=0-8191'])
                    for header in requests:
                        start, end = map(int, header.removeprefix('bytes=').split('-'))
                        self.assertLessEqual(end-start+1, 8192)
                else:
                    result = reader.panel_fetch(source, 'stable', digest[7:]+'.tar.gz', 5*1024*1024)
                    self.assertEqual(requests, [None])
                self.assertEqual(result, data)

    def test_real_http_corruption_rejected_by_legacy_range_readers(self):
        data = bytes(range(256))*100
        digest = 'sha256:'+hashlib.sha256(data).hexdigest()
        for reader in self.readers():
            if not hasattr(reader, 'panel_archive'): continue
            with self.subTest(reader=reader.__name__), controller(data, corrupt=True) as (source, _):
                with self.assertRaisesRegex(ValueError, 'checksum'):
                    reader.panel_archive(source, 'stable', digest)

    def test_metadata_keeps_its_separate_16_kib_limit(self):
        with controller(b'archive', b' '*(16384+1)) as (source, _):
            with self.assertRaisesRegex(ValueError, 'size limit'):
                updates.panel_release(source, 'stable')

    def test_large_archive_download_uses_small_independent_ranges_and_validates_final_digest(self):
        data=bytes(range(256))*200
        digest='sha256:'+hashlib.sha256(data).hexdigest()
        ranges=[]
        def part(source, selected, suffix, start, end):
            self.assertLessEqual(end-start+1,8192)
            self.assertEqual(suffix,digest[7:]+'.tar.gz')
            ranges.append((start,end))
            return data[start:end+1],len(data)
        with patch.object(updates,'panel_piece',side_effect=part):
            self.assertEqual(updates.panel_archive({},'stable',digest),data)
        self.assertEqual(len(ranges),7)
        self.assertEqual(ranges[0],(0,8191))

    def test_ranges_reject_ignored_or_mixed_responses_before_installation(self):
        source={'url':'https://controller.example/relay-agent/releases','credential':'a'*64,'host_id':'b'*32}
        for status, header, data in [(200,'',b'x'*8192),(206,'bytes 1-8192/9000',b'x'*8192),
                (206,'bytes 0-8191/6000000',b'x'*8192),(206,'bytes 0-8191/9000',b'x'*200)]:
            response=MagicMock();response.status=status;response.headers={'Content-Range':header};response.read.return_value=data
            response.__enter__.return_value=response
            opener=MagicMock();opener.open.return_value=response
            with patch.object(updates.urllib.request,'build_opener',return_value=opener),self.assertRaises(Exception):
                updates.panel_piece(source,'stable','c'*64+'.tar.gz',0,8191)
        response=MagicMock();response.status=206;response.headers={'Content-Range':'bytes 0-8191/9000'};response.read.return_value=b'x'*8192
        response.__enter__.return_value=response
        opener=MagicMock();opener.open.return_value=response
        with patch.object(updates.urllib.request,'build_opener',return_value=opener):
            data,total=updates.panel_piece(source,'stable','c'*64+'.tar.gz',0,8191)
        self.assertEqual((len(data),total),(8192,9000))
        request=opener.open.call_args.args[0]
        self.assertEqual(request.get_header('Range'),'bytes=0-8191')
        self.assertEqual(request.get_header('Authorization'),'Bearer '+'a'*64)

    def test_only_read_failures_are_retried_and_corrupted_or_mixed_archives_are_rejected(self):
        from urllib.error import HTTPError
        data=b'complete';digest='sha256:'+hashlib.sha256(data).hexdigest()
        with patch.object(updates,'panel_piece',side_effect=[TimeoutError(),(data,len(data))]) as get:
            self.assertEqual(updates.panel_archive({},'stable',digest),data)
            self.assertEqual(get.call_count,2)
        with patch.object(updates,'panel_piece',side_effect=HTTPError('https://controller.example',401,'denied',{},None)) as get:
            with self.assertRaises(HTTPError):updates.panel_archive({},'stable',digest)
            self.assertEqual(get.call_count,1)
        with patch.object(updates,'panel_piece',return_value=(b'changed',7)):
            with self.assertRaises(ValueError):updates.panel_archive({},'stable',digest)
        with patch.object(updates,'panel_piece',side_effect=[(b'x'*8192,9000),(b'x'*808,9001)]):
            with self.assertRaises(ValueError):updates.panel_archive({},'stable',digest)


if __name__ == '__main__': unittest.main()
