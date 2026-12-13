from copy import deepcopy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile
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
        self.runs = []
        self.artifacts = []
        self.candidate_archives = {}
        self.commit_trees = {}

    def request(self, path, method='GET', body=None, *, missing=False):
        if method != 'GET': self.mutations.append((method, path))
        if path.startswith('actions/workflows/'):
            return {'workflow_runs':deepcopy(self.runs)}
        if path.startswith('actions/runs/'):
            return {'artifacts':deepcopy(self.artifacts)}
        if path.startswith('git/commits/'):
            return {'tree':{'sha':self.commit_trees.get(path.split('/')[-1],'0'*40)}}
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
                'url': publisher.updates.API_PREFIX + 'releases/assets/' + str(len(release['assets']) + 1),
                'browser_download_url': f'https://github.com/aske312/agent-relay/releases/download/{tag}/{path.name}'})
            if self.fail_upload:
                self.fail_upload = False
                raise RuntimeError('Lost upload response')

    def download(self, tag, folder):
        for asset in self.releases[tag]['assets']:
            (folder / asset['name']).write_bytes(self.files[tag, asset['name']])

    def download_candidate(self, artifact):
        return self.candidate_archives[artifact['id']]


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

    def production(self):
        publisher.publish(self.github,self.plan,self.output)
        self.git('tag',self.plan['tag'])
        buffer=io.BytesIO()
        with zipfile.ZipFile(buffer,'w') as archive:
            for name in NAMES: archive.writestr(name,(self.output/name).read_bytes())
        body=buffer.getvalue()
        self.github.runs=[{'id':11,'head_sha':self.plan['commit'],'status':'completed','conclusion':'success','event':'push','head_branch':'test-agent'}]
        self.github.artifacts=[{'id':21,'name':self.plan['tag']+'-attempt.1','expired':False,'size_in_bytes':len(body),'digest':'sha256:'+hashlib.sha256(body).hexdigest(),'archive_download_url':publisher.updates.API_PREFIX+'actions/artifacts/21/zip'}]
        self.github.candidate_archives[21]=body
        self.github.commit_trees[self.plan['commit']]=self.plan['tree']
        self.commit()
        production=planner.release_plan(self.root,channel='production')
        builder.build_release(self.root,self.output,production)
        return production

    def test_explicit_version_and_rc_counter_preserve_identical_tree_identity(self):
        self.assertEqual(self.plan['release_version'],'v1.6.11-rc.1')
        self.git('tag',self.plan['tag']);self.commit()
        self.assertEqual(planner.release_plan(self.root),self.plan)
        (self.root/'change').write_text('next candidate');self.commit()
        self.assertEqual(planner.release_plan(self.root)['release_version'],'v1.6.11-rc.2')

    def test_explicit_direct_policy_publishes_stable_without_a_separate_rc(self):
        (self.root/'release-policy.json').write_text(json.dumps({'allow_direct_production': True}))
        with self.assertRaisesRegex(ValueError,'tested RC'):
            planner.release_plan(self.root,channel='production')
        self.commit()
        plan=planner.release_plan(self.root,channel='production')
        self.assertEqual(plan['candidate_tag'],'')
        builder.build_release(self.root,self.output,plan)
        with patch.object(publisher,'ROOT',self.root):
            publisher.publish(self.github,plan,self.output)
        self.assertFalse(self.github.releases[plan['tag']]['draft'])
        self.assertFalse(self.github.releases[plan['tag']]['prerelease'])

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

    def test_test_build_publishes_immutable_canonical_prerelease(self):
        publisher.publish(self.github,self.plan,self.output)
        self.assertEqual(self.github.refs[self.plan['tag']],self.plan['commit'])
        candidate = self.github.releases[self.plan['tag']]
        self.assertFalse(candidate['draft'])
        self.assertTrue(candidate['prerelease'])
        self.assertEqual({a['name'] for a in candidate['assets']}, set(NAMES))
        count=len(self.github.mutations);publisher.publish(self.github,self.plan,self.output)
        self.assertEqual(len(self.github.mutations),count)

    def test_lost_upload_resumes_draft_without_overwriting_existing_archive(self):
        production=self.production()
        self.github.fail_upload=True
        with patch.object(publisher,'ROOT',self.root):
            with self.assertRaises(RuntimeError): publisher.publish(self.github,production,self.output)
            saved=self.github.files[production['tag'],NAMES[0]]
            builder.build_release(self.root,self.output,production);publisher.publish(self.github,production,self.output)
        self.assertEqual(saved,self.github.files[production['tag'],NAMES[0]])
        self.assertFalse(self.github.releases[production['tag']]['draft'])

    def test_foreign_immutable_tag_and_mixed_metadata_fail_before_mutation(self):
        self.github.refs[self.plan['tag']]='f'*40
        with self.assertRaisesRegex(ValueError,'different code'): publisher.publish(self.github,self.plan,self.output)
        self.assertFalse(self.github.mutations)
        metadata=json.loads((self.output/NAMES[1]).read_text());metadata['commit']='e'*40
        (self.output/NAMES[1]).write_text(json.dumps(metadata))
        with self.assertRaises(ValueError): publisher.publish(self.github,self.plan,self.output)
        self.assertFalse(self.github.mutations)

    def test_production_uses_verified_artifact_and_only_one_stable_release(self):
        production=self.production()
        with patch.object(publisher,'ROOT',self.root): publisher.publish(self.github,production,self.output)
        self.assertIn(self.plan['tag'],self.github.refs)
        self.assertEqual(set(self.github.releases),{self.plan['tag'],'agent-v1.6.11'})
        self.assertFalse(self.github.releases['agent-v1.6.11']['prerelease'])
        count=len(self.github.mutations);self.github.artifacts=[]
        with patch.object(publisher,'ROOT',self.root): publisher.publish(self.github,production,self.output)
        self.assertEqual(len(self.github.mutations),count)

    def test_unpublished_rc_cannot_authorize_production(self):
        production=self.production()
        self.github.releases[self.plan['tag']]['draft']=True
        self.github.runs[0]['conclusion']='failure'
        with patch.object(publisher,'ROOT',self.root),self.assertRaises((ValueError,RuntimeError)): publisher.publish(self.github,production,self.output)
        self.assertNotIn('agent-v1.6.11',self.github.refs)

    def test_artifact_discovery_rejects_failed_foreign_and_expired_builds(self):
        self.production()
        original=deepcopy(self.github.runs[0])
        for change in ({'conclusion':'failure'},{'event':'pull_request'},{'head_branch':'agent'},
                       {'head_repository':{'full_name':'another/repository'}},{'head_sha':'f'*40}):
            self.github.runs[0]={**original,**change}
            with self.assertRaises(ValueError): publisher.legacy.find_test_artifact(self.github.request,commit=self.plan['commit'],tag=self.plan['tag'])
        self.github.runs[0]=original
        self.github.artifacts[0]['expired']=True
        with self.assertRaises(ValueError): publisher.legacy.find_test_artifact(self.github.request)

    def test_historical_actions_source_still_validates_zip_when_no_canonical_release_exists(self):
        self.production();calls=[]
        self.github.releases.clear()
        def fetch(url, limit):
            calls.append(url)
            if url.endswith('/zip'): return self.github.candidate_archives[21]
            return json.dumps(self.github.request(url.removeprefix(publisher.updates.API_PREFIX))).encode()
        artifact=publisher.legacy.find_test_artifact(self.github.request)
        bundle=publisher.updates.unpack_test_artifact(self.github.download_candidate(artifact),artifact)
        with patch.object(publisher.updates,'fetch',side_effect=fetch):
            with self.assertRaises(ValueError): publisher.updates.test_release()
        self.assertFalse(any('/actions/' in url for url in calls))
        artifact=publisher.legacy.find_test_artifact(self.github.request)
        self.assertEqual(bundle['digest'],'sha256:'+hashlib.sha256(bundle['_archive']).hexdigest())
        corrupted=self.github.candidate_archives[21]+b'corrupt'
        with self.assertRaises(ValueError): publisher.updates.unpack_test_artifact(corrupted,artifact)
        buffer=io.BytesIO()
        with zipfile.ZipFile(buffer,'w') as archive:
            archive.writestr('../relay-agent.tar.gz',bundle['_archive'])
            archive.writestr('relay-agent-version.json',bundle['_metadata'])
        malicious=buffer.getvalue();forged={**artifact,'digest':'sha256:'+hashlib.sha256(malicious).hexdigest()}
        with self.assertRaises(ValueError): publisher.updates.unpack_test_artifact(malicious,forged)

    def test_canonical_test_source_works_without_actions_and_rejects_corruption_without_fallback(self):
        self.production();calls=[]
        self.github.runs=[];self.github.artifacts=[]
        def fetch(url, limit):
            calls.append(url)
            if '/releases/assets/' in url:
                release=self.github.releases[self.plan['tag']]
                asset=next(a for a in release['assets'] if a['url']==url)
                return self.github.files[self.plan['tag'],asset['name']]
            return json.dumps(self.github.request(url.removeprefix(publisher.updates.API_PREFIX))).encode()
        with patch.object(publisher.updates,'fetch',side_effect=fetch):
            bundle=publisher.updates.test_release()
            self.assertEqual(bundle['_archive'],self.github.files[self.plan['tag'],NAMES[0]])
            self.assertFalse(any('/actions/' in url for url in calls))
            calls.clear()
            self.github.files[self.plan['tag'],NAMES[0]]=b'corrupt'
            with self.assertRaises(ValueError): publisher.updates.test_release()
            self.assertFalse(any('/actions/' in url for url in calls))

    def test_artifact_metadata_cannot_claim_another_source_commit(self):
        self.production()
        artifact=publisher.legacy.find_test_artifact(self.github.request)
        bundle=publisher.updates.unpack_test_artifact(self.github.candidate_archives[21],artifact)
        metadata=json.loads(bundle['_metadata']);metadata['commit']='f'*40
        buffer=io.BytesIO()
        with zipfile.ZipFile(buffer,'w') as archive:
            archive.writestr('relay-agent.tar.gz',bundle['_archive'])
            archive.writestr('relay-agent-version.json',json.dumps(metadata))
        body=buffer.getvalue();forged={**artifact,'digest':'sha256:'+hashlib.sha256(body).hexdigest()}
        with self.assertRaises(ValueError): publisher.updates.unpack_test_artifact(body,forged)

    def test_empty_merge_can_reuse_candidate_only_with_the_same_tree(self):
        self.production()
        merge=self.git('rev-parse','HEAD')
        self.github.runs[0]['head_sha']=merge
        self.github.commit_trees[merge]=self.plan['tree']
        artifact=publisher.legacy.find_test_artifact(self.github.request,commit=self.plan['commit'],tag=self.plan['tag'])
        bundle=publisher.updates.unpack_test_artifact(self.github.candidate_archives[21],artifact)
        self.assertEqual(json.loads(bundle['_metadata'])['commit'],self.plan['commit'])
        self.github.commit_trees[merge]='f'*40
        with self.assertRaises(ValueError): publisher.legacy.find_test_artifact(self.github.request)

    def test_stable_source_accepts_version_tags_and_rejects_test_releases(self):
        tag='agent-v1.6.12'
        asset={'name':NAMES[0],'url':publisher.updates.API_PREFIX+'releases/assets/123',
               'digest':'sha256:'+'a'*64,'browser_download_url':f'https://github.com/aske312/agent-relay/releases/download/{tag}/'+NAMES[0]}
        release={'tag_name':tag,'prerelease':False,'assets':[asset]}
        self.assertEqual(publisher.updates.release_asset(release),asset)
        with self.assertRaises(ValueError): publisher.updates.release_asset({**release,'prerelease':True})
        with self.assertRaises(ValueError): publisher.updates.release_asset({**release,'tag_name':tag+'-rc.1'})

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
