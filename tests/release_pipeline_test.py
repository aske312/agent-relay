from copy import deepcopy
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
from release_metadata import FILES, NAMES, verify_artifacts

def module(name, path):
    spec=importlib.util.spec_from_file_location(name,ROOT/path)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value

planner=module('agent_release_plan','scripts/release-version.py')
builder=module('agent_release_builder','scripts/build-release.py')
publisher=module('agent_release_publisher','scripts/publish-release.py')
bumper=module('agent_version_bump','scripts/bump-version.py')

class GitHubFixture:
    def __init__(self):
        self.refs = {}; self.releases = {}; self.files = {}; self.mutations = []
        self.fail_upload = False

    def request(self, path, method='GET', body=None, *, missing=False):
        if method != 'GET': self.mutations.append((method, path))
        if path.startswith('git/ref/tags/'):
            value = self.refs.get(path.removeprefix('git/ref/tags/'))
            return {'object': {'type': 'commit', 'sha': value}} if value else None
        if path == 'git/refs':
            self.refs[body['ref'].removeprefix('refs/tags/')] = body['sha']; return {}
        if path.startswith('git/refs/tags/'):
            self.refs.pop(path.removeprefix('git/refs/tags/')); return None
        if path.startswith('releases/tags/'):
            value = self.releases.get(path.removeprefix('releases/tags/'))
            if value and not value['draft']: return deepcopy(value)
            if missing: return None
            raise RuntimeError('Not Found (HTTP 404)')
        if path.startswith('releases?'):
            page = int(path.split('page=')[-1])
            return deepcopy(list(self.releases.values())[(page-1)*100:page*100])
        if path == 'releases':
            value = {**body, 'id': len(self.releases) + 1, 'published_at': None, 'assets': []}
            self.releases[body['tag_name']] = value
            return deepcopy(value)
        if path.startswith('releases/'):
            release = next(r for r in self.releases.values() if r['id'] == int(path.split('/')[1]))
            if method == 'GET': return deepcopy(release)
            if method == 'DELETE':
                self.releases.pop(release['tag_name']); return None
            release.update(body)
            if body.get('draft') is False: release['published_at'] = '2026-12-02T00:00:00Z'
            return deepcopy(release)
        raise AssertionError((path, method))

    def upload(self, tag, paths):
        self.mutations.append(('UPLOAD', tag))
        release = self.releases[tag]
        for path in paths:
            if any(a['name'] == path.name for a in release['assets']): raise AssertionError('Asset overwrite')
            body = path.read_bytes(); self.files[tag, path.name] = body
            release['assets'].append({'name': path.name, 'state': 'uploaded', 'size': len(body),
                'digest': 'sha256:' + hashlib.sha256(body).hexdigest(),
                'browser_download_url': f'https://github.com/aske312/agent-relay/releases/download/{tag}/{path.name}'})
            if self.fail_upload:
                self.fail_upload = False
                raise RuntimeError('Lost upload response')

    def download(self, tag, folder):
        for asset in self.releases[tag]['assets']:
            (folder / asset['name']).write_bytes(self.files[tag, asset['name']])


class ReleasePipelineTests(unittest.TestCase):
    def setUp(self):
        self.folder=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.root=self.folder/'repo';self.root.mkdir()
        self.output=self.folder/'outputs'
        self.git('init','--quiet')
        source=self.root/'protocol-images/relay-agent';source.mkdir(parents=True)
        for name in FILES: (source/name).write_text('# fixture\n')
        (source/'agent.py').write_text("VERSION = '1.6.11'\n")
        (source/'manifest.json').write_text(json.dumps({'id':'relay-agent','version':'1.6.11','source_branch':'test-agent'}))
        (self.root/'README.md').write_text('[1.6.11](protocol-images/relay-agent/manifest.json)\n')
        self.commit()
        self.plan=planner.release_plan(self.root)
        builder.build_release(self.root,self.output,self.plan)
        self.github=GitHubFixture()

    def git(self,*args):
        return subprocess.check_output(['git','-c','user.name=Release test','-c','user.email=test@example.invalid',*args],cwd=self.root,text=True,stderr=subprocess.STDOUT).strip()

    def commit(self):
        self.git('add','.')
        self.git('commit','--quiet','--allow-empty','-m','test')

    def test_explicit_version_and_rc_counter_preserve_identical_tree_identity(self):
        self.assertEqual(self.plan['release_version'],'v1.6.11-rc.1')
        self.git('tag',self.plan['tag']);self.commit()
        self.assertEqual(planner.release_plan(self.root),self.plan)
        (self.root/'change').write_text('next candidate');self.commit()
        self.assertEqual(planner.release_plan(self.root)['release_version'],'v1.6.11-rc.2')

    def test_production_requires_same_tested_tree_and_explicit_version_bump(self):
        with self.assertRaisesRegex(ValueError,'tested RC'): planner.release_plan(self.root,channel='production')
        self.git('tag',self.plan['tag']);self.commit()
        self.assertEqual(planner.release_plan(self.root,channel='production')['version'],'v1.6.11')
        self.git('tag','agent-v1.6.11')
        (self.root/'change').write_text('new code');self.commit()
        with self.assertRaisesRegex(ValueError,'bump'): planner.release_plan(self.root)
        self.assertEqual(bumper.bump_version(self.root,'patch'),'1.6.12')
        self.commit()
        self.assertEqual(planner.release_plan(self.root)['release_version'],'v1.6.12-rc.1')

    def test_version_bump_rejects_downgrade_and_prerelease_without_writes(self):
        before=(self.root/'protocol-images/relay-agent/manifest.json').read_bytes()
        for value in ('0.1.0','1.6.11','2.0.0-rc.1','02.0.0'):
            with self.assertRaises(ValueError): bumper.bump_version(self.root,value)
            self.assertEqual((self.root/'protocol-images/relay-agent/manifest.json').read_bytes(),before)

    def test_planner_reads_verified_revision_and_checks_runtime_version(self):
        revision=self.plan['commit'];bumper.bump_version(self.root,'minor');self.commit()
        self.assertEqual(planner.release_plan(self.root,revision)['version'],'v1.6.11')
        (self.root/'protocol-images/relay-agent/agent.py').write_text("VERSION = '1.0.0'\n");self.commit()
        with self.assertRaisesRegex(ValueError,'differ'): planner.release_plan(self.root)

    def test_rebuild_is_byte_identical_and_payload_matches_the_plan(self):
        before={name:(self.output/name).read_bytes() for name in NAMES}
        builder.build_release(self.root,self.output,self.plan)
        self.assertEqual(before,{name:(self.output/name).read_bytes() for name in NAMES})
        verify_artifacts(self.output,self.plan)
        with self.assertRaises(ValueError): builder.build_release(self.root,self.output,{**self.plan,'tree':'f'*40})

    def test_publication_creates_immutable_version_and_identical_channel_alias(self):
        publisher.publish(self.github,self.plan,self.output)
        for name in NAMES: self.assertEqual(self.github.files[self.plan['tag'],name],self.github.files['agent-test-latest',name])
        count=len(self.github.mutations);publisher.publish(self.github,self.plan,self.output)
        self.assertEqual(len(self.github.mutations),count)

    def test_lost_upload_resumes_draft_without_overwriting_existing_archive(self):
        self.github.fail_upload=True
        with self.assertRaises(RuntimeError): publisher.publish(self.github,self.plan,self.output)
        self.assertNotIn('agent-test-latest',self.github.refs)
        saved=self.github.files[self.plan['tag'],NAMES[0]]
        builder.build_release(self.root,self.output,self.plan);publisher.publish(self.github,self.plan,self.output)
        self.assertEqual(saved,self.github.files[self.plan['tag'],NAMES[0]])
        self.assertFalse(self.github.releases[self.plan['tag']]['draft'])

    def test_foreign_immutable_tag_and_mixed_metadata_fail_before_mutation(self):
        self.github.refs[self.plan['tag']]='f'*40
        with self.assertRaisesRegex(ValueError,'different code'): publisher.publish(self.github,self.plan,self.output)
        self.assertFalse(self.github.mutations)
        metadata=json.loads((self.output/NAMES[1]).read_text());metadata['commit']='e'*40
        (self.output/NAMES[1]).write_text(json.dumps(metadata))
        with self.assertRaises(ValueError): publisher.publish(self.github,self.plan,self.output)
        self.assertFalse(self.github.mutations)

    def test_production_uses_published_rc_and_keeps_versioned_candidate(self):
        publisher.publish(self.github,self.plan,self.output)
        self.git('tag',self.plan['tag']);self.commit()
        production=planner.release_plan(self.root,channel='production')
        builder.build_release(self.root,self.output,production)
        with patch.object(publisher,'ROOT',self.root): publisher.publish(self.github,production,self.output)
        self.assertIn(self.plan['tag'],self.github.releases)
        self.assertFalse(self.github.releases['agent-v1.6.11']['prerelease'])
        self.assertFalse(self.github.releases['agent-latest']['prerelease'])

    def test_unpublished_rc_cannot_authorize_production(self):
        self.github.fail_upload=True
        with self.assertRaises(RuntimeError): publisher.publish(self.github,self.plan,self.output)
        self.git('tag',self.plan['tag'])
        production=planner.release_plan(self.root,channel='production');builder.build_release(self.root,self.output,production)
        with patch.object(publisher,'ROOT',self.root),self.assertRaises((ValueError,RuntimeError)): publisher.publish(self.github,production,self.output)
        self.assertNotIn('agent-v1.6.11',self.github.refs)

    def test_packaged_runtime_displays_rc_but_source_displays_base_version(self):
        import shutil
        source=ROOT/'protocol-images/relay-agent';staged=self.folder/'runtime';staged.mkdir()
        for name in FILES: shutil.copyfile(source/name,staged/name)
        manifest=json.loads((staged/'manifest.json').read_text());version=manifest['version']
        manifest['release_version']='v'+version+'-rc.2';(staged/'manifest.json').write_text(json.dumps(manifest))
        reported=subprocess.check_output([sys.executable,str(staged/'agent.py'),'--version'],text=True).strip()
        self.assertEqual(reported,version+'-rc.2')
        source_report=subprocess.check_output([sys.executable,str(source/'agent.py'),'--version'],text=True).strip()
        self.assertEqual(source_report,version)


if __name__ == '__main__': unittest.main()


