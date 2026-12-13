"""Publish immutable TEST and stable releases without Actions Storage.

Retries reconcile existing drafts and reuse canonical archives. They never
replace an immutable asset or silently retry an uncertain remote mutation.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
from release_metadata import NAMES, validate_release, verify_artifacts
import legacy_test_candidate as legacy
spec = importlib.util.spec_from_file_location('agent_test_source', ROOT/'protocol-images/relay-agent/update.py')
updates = importlib.util.module_from_spec(spec)
spec.loader.exec_module(updates)

spec_policy = importlib.util.spec_from_file_location('release_version_policy', ROOT / 'scripts/release-version.py')
release_policy = importlib.util.module_from_spec(spec_policy)
spec_policy.loader.exec_module(release_policy)


def digest(path):
    with Path(path).open('rb') as source:
        return 'sha256:' + hashlib.file_digest(source, 'sha256').hexdigest()


class GitHub:
    def __init__(self, repository):
        self.repository = repository

    def command(self, *args):
        result = subprocess.run(['gh', *args], capture_output=True, text=True, encoding='utf-8')
        if result.returncode:
            raise RuntimeError(result.stderr.strip() or 'GitHub command failed')
        return result.stdout

    def request(self, path, method='GET', body=None, *, missing=False):
        with tempfile.TemporaryDirectory(prefix='release-request-') as name:
            args = ['api', '--method', method, f'repos/{self.repository}/{path}']
            if body is not None:
                file = Path(name) / 'body.json'; file.write_text(json.dumps(body), encoding='utf-8')
                args += ['--input', str(file)]
            try:
                output = self.command(*args)
            except RuntimeError as exc:
                if missing and 'HTTP 404' in str(exc): return None
                raise
            return json.loads(output) if output.strip() else None

    def upload(self, tag, paths):
        self.command('release', 'upload', tag, *map(str, paths), '--repo', self.repository)

    def download_candidate(self, artifact):
        with tempfile.TemporaryDirectory(prefix='candidate-archive-') as name:
            path = Path(name)/'candidate.zip'
            with path.open('wb') as output:
                result = subprocess.run(['gh','api',f'repos/{self.repository}/actions/artifacts/{artifact["id"]}/zip'],stdout=output,stderr=subprocess.PIPE)
            if result.returncode: raise RuntimeError(result.stderr.decode('utf-8',errors='replace'))
            if path.stat().st_size > 6*1024*1024: raise ValueError('Candidate artifact exceeds size limit')
            return path.read_bytes()

    def download(self, tag, folder):
        self.command('release', 'download', tag, '--repo', self.repository, '--dir', str(folder), '--pattern', 'relay-agent*')


def reserve_tag(github, tag, commit):
    reference = github.request('git/ref/tags/' + tag, missing=True)
    if reference:
        obj = reference['object']
        for _ in range(5):
            if obj['type'] == 'commit': break
            if obj['type'] != 'tag': raise ValueError('Invalid release tag object')
            obj = github.request('git/tags/' + obj['sha'])['object']
        if obj['type'] != 'commit' or obj['sha'] != commit:
            raise ValueError('Immutable release tag points to different code')
    else:
        github.request('git/refs', 'POST', {'ref': 'refs/tags/' + tag, 'sha': commit})


def find_release(github, tag):
    release = github.request('releases/tags/' + tag, missing=True)
    if release is not None:
        return release
    # The by-tag endpoint returns 404 for drafts. Authenticated listing includes
    # drafts, so an interrupted upload must be reconciled before creating one.
    page = 1
    while True:
        records = github.request(f'releases?per_page=100&page={page}')
        for record in records:
            if record['tag_name'] == tag:
                return github.request('releases/' + str(record['id']))
        if len(records) < 100:
            return None
        page += 1


def versioned_release(github, plan, artifacts, folder):
    tag = plan['tag']
    release = find_release(github, tag)
    if release and (release['target_commitish'] != plan['commit'] or release.get('prerelease') != (plan['channel'] == 'test')):
        raise ValueError('Immutable release identity changed')
    reserve_tag(github, tag, plan['commit'])
    if release is None:
        release = github.request('releases', 'POST', {'tag_name': tag, 'target_commitish': plan['commit'],
            'name': 'Relay Agent ' + plan['release_version'], 'body': f"Application {plan['version']}; tree {plan['tree']}; commit {plan['commit']}.",
            'draft': True, 'prerelease': plan['channel'] == 'test', 'make_latest': 'false'})
    existing = {asset['name'] for asset in release.get('assets', [])}
    if existing - set(NAMES): raise ValueError('Unexpected immutable release asset')
    missing = [artifacts / name for name in NAMES if name not in existing]
    if missing:
        if not release.get('draft'): raise ValueError('Published immutable release is incomplete; assets will not be replaced')
        github.upload(tag, missing)
    release = github.request('releases/' + str(release['id']))
    if sorted(asset['name'] for asset in release.get('assets', [])) != sorted(NAMES):
        raise ValueError('Canonical release must contain the runtime archive and version metadata')
    github.download(tag, folder)
    for asset in release['assets']:
        file = folder / asset['name']
        if asset.get('state') != 'uploaded' or digest(file) != asset.get('digest'):
            raise ValueError('Canonical release asset digest does not match')
    verify_artifacts(folder, plan)
    if release.get('draft'):
        release = github.request('releases/' + str(release['id']), 'PATCH', {'draft': False, 'make_latest': 'true' if plan['channel'] == 'production' else 'false'})
    validate_release(release, tag, plan['commit'])
    return release


def publish(github, plan, artifacts):
    verify_artifacts(artifacts,plan)
    if plan['channel']=='test':
        with tempfile.TemporaryDirectory(prefix='canonical-candidate-') as name:
            versioned_release(github, plan, artifacts, Path(name))
        return
    existing=find_release(github,plan['tag'])
    if (not existing or existing.get('draft')) and not plan['candidate_tag'] and not release_policy.direct_production_allowed(ROOT, plan['commit']):
        raise ValueError('Missing verified RC for production')
    if (not existing or existing.get('draft')) and plan['candidate_tag']:
        candidate_commit=subprocess.check_output(['git','rev-parse',plan['candidate_tag']+'^{commit}'],cwd=ROOT,text=True).strip()
        candidate_tree=subprocess.check_output(['git','rev-parse',plan['candidate_tag']+'^{tree}'],cwd=ROOT,text=True).strip()
        if candidate_tree!=plan['tree']: raise ValueError('Production differs from the verified candidate')
        with tempfile.TemporaryDirectory(prefix='verified-candidate-') as name:
            folder=Path(name)
            candidate=find_release(github,plan['candidate_tag'])
            if candidate is not None:
                validate_release(candidate,plan['candidate_tag'],candidate_commit)
                if candidate.get('prerelease') is not True:
                    raise ValueError('Production requires a published TEST candidate')
                github.download(plan['candidate_tag'],folder)
                for asset in candidate['assets']:
                    if digest(folder/asset['name']) != asset['digest']:
                        raise ValueError('Candidate asset digest mismatch')
            else:
                # Compatibility for already published historical Actions candidates.
                # New candidates always have a canonical prerelease.
                artifact=legacy.find_test_artifact(github.request,commit=candidate_commit,tag=plan['candidate_tag'])
                bundle=updates.unpack_test_artifact(github.download_candidate(artifact),artifact)
                (folder/NAMES[0]).write_bytes(bundle['_archive'])
                (folder/NAMES[1]).write_bytes(bundle['_metadata'])
            candidate_plan={**plan,'channel':'test','commit':candidate_commit,'release_version':plan['candidate_tag'].removeprefix('agent-')}
            verify_artifacts(folder,candidate_plan)
    with tempfile.TemporaryDirectory(prefix='canonical-release-') as name:
        versioned_release(github,plan,artifacts,Path(name))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifacts', type=Path, default=ROOT / 'outputs')
    parser.add_argument('--repository', default=os.getenv('GITHUB_REPOSITORY', 'aske312/agent-relay'))
    args = parser.parse_args()
    plan = {key: os.environ['PLAN_' + key.upper()] for key in ('version', 'release_version', 'channel', 'commit', 'tree', 'candidate_tag', 'tag')}
    publish(GitHub(args.repository), plan, args.artifacts)
    print(('Published TEST prerelease: ' if plan['channel']=='test' else 'Published stable release: ')+plan['release_version'])
