import hashlib
import ast
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
from contextlib import ExitStack
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from delivery_http import controller

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
import delivery_delta as delta
spec=importlib.util.spec_from_file_location('compact_builder',ROOT/'scripts/build-release.py')
builder=importlib.util.module_from_spec(spec);spec.loader.exec_module(builder)


class CompactDeliveryTests(unittest.TestCase):
    def setUp(self):
        self.folder=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.repo=self.folder/'repo';source=self.repo/'protocol-images/relay-agent';source.mkdir(parents=True)
        for name in delta.FILES:shutil.copyfile(ROOT/'protocol-images/relay-agent'/name,source/name)
        # A valid canonical fixture whose delivery is always larger than 16 KiB,
        # independently of the size of the production runtime's next change.
        manifest_path = source/'manifest.json'
        manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
        manifest['description'] = ''.join(hashlib.sha256(str(i).encode()).hexdigest() for i in range(400))
        manifest_path.write_text(json.dumps(manifest), encoding='utf-8')
        def git(*args):return subprocess.check_output(['git',*args],cwd=self.repo,text=True).strip()
        git('init','--quiet');git('add','.')
        git('-c','user.name=Compact test','-c','user.email=test@example.invalid','commit','--quiet','-m','fixture')
        version=json.loads((source/'manifest.json').read_text(encoding='utf-8'))['version']
        self.plan={'version':'v'+version,'release_version':'v'+version,'channel':'production','commit':git('rev-parse','HEAD'),
                   'tree':git('rev-parse','HEAD^{tree}'),'tag':'agent-v'+version,'candidate_tag':''}
        self.full,self.compact=self.folder/'full',self.folder/'compact'
        builder.build_release(self.repo,self.full,self.plan)
        self.bases=delta.load_bases(ROOT)
        self.original,self.containers=delta.build(self.full,self.compact,self.plan,self.bases)

    def test_invalid_byte_ranges_and_expansion_never_change_staged_or_installed_files(self):
        base = self.bases[0]
        for index, operations in enumerate(([(len(base['agent.py']), 1)], [(-1, 10)], [(0, len(base['agent.py']))]*100, [-1], [10**9])):
            source, library = self.stage(base, 200+index)
            path = source/'agent.py'
            fields = {node.targets[0].id: ast.literal_eval(node.value) for node in ast.parse(path.read_text()).body}
            digest = hashlib.sha256(base['agent.py']).hexdigest()
            fields['DELTA_BASES'][digest] = operations
            path.write_text(''.join(key+' = '+repr(value)+'\n' for key,value in fields.items()))
            before = {name:(source/name).read_bytes() for name in delta.PYTHON_FILES}
            with self.assertRaises(subprocess.CalledProcessError): delta.reconstruct(source, library)
            self.assertEqual(before, {name:(source/name).read_bytes() for name in delta.PYTHON_FILES})
            self.assertTrue(all((library/name).read_bytes() == value for name,value in base.items()))

    def stage(self, base, index):
        source,library=self.folder/('stage'+str(index)),self.folder/('lib'+str(index))
        source.mkdir();library.mkdir()
        for name,body in self.containers.items():(source/name).write_bytes(body)
        for name,body in base.items():(library/name).write_bytes(body)
        return source,library

    def test_all_supported_bases_reconstruct_large_delivery_within_updater_limits(self):
        self.assertGreater((self.compact/delta.NAMES[0]).stat().st_size,16*1024)
        self.assertLessEqual((self.compact/delta.NAMES[0]).stat().st_size,5*1024*1024)
        for index,base in enumerate(self.bases+[{name:self.original[name] for name in delta.PYTHON_FILES}]):
            source,library=self.stage(base,index)
            # Execute exactly the signed installer preflight, without installing services.
            code=self.containers['install.sh'].decode().split("<<'PY_COMPACT'\n",1)[1].split('\nPY_COMPACT',1)[0]
            subprocess.run([sys.executable,'-c',code,str(source),str(library)],check=True,capture_output=True)
            for name in delta.PYTHON_FILES:self.assertEqual((source/name).read_bytes(),self.original[name])
            for name,body in base.items():self.assertEqual((library/name).read_bytes(),body)
        metadata=json.loads((self.compact/delta.NAMES[1]).read_text())
        self.assertEqual(metadata['canonical_digest'],delta.sha256(self.full/delta.NAMES[0]))
        self.assertEqual(metadata['digest'],delta.sha256(self.compact/delta.NAMES[0]))
        # The new installer continues to decode legacy absolute-range carriers.
        base = self.bases[0]
        source, library = self.stage(base, 90)
        for name in delta.PYTHON_FILES:
            fields = {'DELTA_TARGET_SHA256': hashlib.sha256(self.original[name]).hexdigest(),
                      'DELTA_BASES': {hashlib.sha256(base[name]).hexdigest(): delta.byte_ranges(base[name], self.original[name])}}
            (source/name).write_text(''.join(key+' = '+repr(value)+'\n' for key,value in fields.items()))
        delta.reconstruct(source, library)
        for name in delta.PYTHON_FILES: self.assertEqual((source/name).read_bytes(), self.original[name])

    def test_unknown_or_modified_base_is_rejected_before_staged_or_installed_files_change(self):
        base=dict(self.bases[0]);base['update.py']+=b'\n# unexpected local change\n'
        source,library=self.stage(base,100)
        code=self.containers['install.sh'].decode().split("<<'PY_COMPACT'\n",1)[1].split('\nPY_COMPACT',1)[0]
        result=subprocess.run([sys.executable,'-c',code,str(source),str(library)],capture_output=True)
        self.assertNotEqual(result.returncode,0)
        for name in delta.PYTHON_FILES:self.assertEqual((source/name).read_bytes(),self.containers[name])
        for name,body in base.items():self.assertEqual((library/name).read_bytes(),body)

    def test_updater_archive_and_expansion_limits_remain_enforced(self):
        with patch.object(delta, 'compress', return_value=bytes(5*1024*1024+1)):
            with self.assertRaisesRegex(ValueError, 'archive limit'):
                delta.build(self.full, self.folder/'too-large', self.plan, self.bases)
        with patch.object(delta, 'carrier', return_value=bytes(1024*1024+1)):
            with self.assertRaisesRegex(ValueError, 'member'):
                delta.build(self.full, self.folder/'too-expanded', self.plan, self.bases)

    @unittest.skipUnless(shutil.which('openssl') and shutil.which('bash'),'OpenSSL and bash required')
    def test_existing_bridge_worker_accepts_compact_package_and_reconstructs_full_verified_code(self):
        import base64,gzip
        external=os.environ.get('RELAY_UPDATE_BASES_DIR')
        base=json.loads((Path(external)/'bridge-1.6.9.json').read_bytes() if external else
                        gzip.decompress((ROOT/'tests/fixtures/update-bases/bridge-1.6.9.json.gz').read_bytes()))
        base={key:base64.b64decode(value) for key,value in base.items()}
        library=self.folder/'old-worker';library.mkdir()
        for key,body in base.items():(library/key).write_bytes(body)
        (library/'manifest.json').write_text('{"version":"1.6.9"}')
        spec=importlib.util.spec_from_file_location('legacy_compact_worker',library/'update.py')
        worker=importlib.util.module_from_spec(spec);spec.loader.exec_module(worker)
        key=self.folder/'signing.pem'
        subprocess.run(['openssl','genpkey','-algorithm','ED25519','-out',str(key)],check=True,capture_output=True)
        public=subprocess.check_output(['openssl','pkey','-in',str(key),'-pubout'])
        raw=(self.compact/delta.NAMES[1]).read_bytes()
        signature=subprocess.check_output(['openssl','pkeyutl','-sign','-rawin','-inkey',str(key),'-in',str(self.compact/delta.NAMES[1])])
        envelope=json.dumps({'metadata':base64.b64encode(raw).decode(),'signature':base64.b64encode(signature).decode()}).encode()
        config=self.folder/'old-config';state=self.folder/'old-state';config.mkdir();state.mkdir()
        (config/'config.json').write_text('{}');(config/'updates.json').write_text('{"enabled":true}')
        original_run=subprocess.run;installs=[]
        def run(command,**kwargs):
            # Run the real compile check with this test interpreter on Windows,
            # where python3 can resolve to the Microsoft Store placeholder.
            if command[0]=='python3': command=[sys.executable,*command[1:]]
            if command[:2]==['bash','-n']: command=[*command[:2],Path(command[2]).as_posix()]
            if command[0]=='bash' and Path(command[1]).name=='install.sh':
                source=Path(command[1]).parent
                code=(source/'install.sh').read_text(encoding='utf-8').split("<<'PY_COMPACT'\n",1)[1].split('\nPY_COMPACT',1)[0]
                original_run([sys.executable,'-c',code,str(source),str(library)],check=True,capture_output=True)
                for name in delta.PYTHON_FILES:self.assertEqual((source/name).read_bytes(),self.original[name])
                installs.append(command);return SimpleNamespace(returncode=0)
            return original_run(command,**kwargs)
        with ExitStack() as stack:
            for name,value in [('ROOT',config),('STATE',state),('PUBLIC_KEY',public)]:stack.enter_context(patch.object(worker,name,value))
            stack.enter_context(patch.object(worker.os,'geteuid',return_value=0,create=True))
            stack.enter_context(patch.object(worker.os,'chown',create=True))
            stack.enter_context(patch.object(worker,'open',side_effect=lambda path,*args,**kw:open(self.folder/'lock' if str(path).startswith('/run/lock/') else path,*args,**kw),create=True))
            stack.enter_context(patch.dict(sys.modules,{'fcntl':SimpleNamespace(flock=lambda *_:None,LOCK_EX=2,LOCK_NB=4)}))
            source, requests = stack.enter_context(controller((self.compact/delta.NAMES[0]).read_bytes(), envelope))
            stack.enter_context(patch.object(worker,'panel_source',return_value=source))
            stack.enter_context(patch.object(worker.subprocess,'run',side_effect=run))
            worker.main()
        self.assertEqual(len(installs),1)
        self.assertEqual(requests, [None])  # The old 1.6.9 reader downloads the full archive.
        self.assertEqual(json.loads((config/'installed-release.json').read_text())['version'],self.plan['version'].removeprefix('v'))


if __name__=='__main__':unittest.main()
