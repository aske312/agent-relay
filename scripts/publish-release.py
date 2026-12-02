"""Publish immutable versioned archives, then update legacy channel aliases.

Retries reconcile existing drafts and reuse canonical archives. They never
replace an immutable asset or silently retry an uncertain remote mutation.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
from release_metadata import NAMES, validate_release, verify_artifacts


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
    verify_artifacts(artifacts, plan)
    if plan['channel'] == 'production':
        # A Git tag alone can be left by an interrupted draft publication.
        # Promotion requires a published candidate with both verified assets.
        if not plan['candidate_tag']: raise ValueError('Missing published RC for production')
        candidate = github.request('releases/tags/' + plan['candidate_tag'])
        candidate_commit = subprocess.check_output(['git', 'rev-parse', plan['candidate_tag'] + '^{commit}'], cwd=ROOT, text=True).strip()
        candidate_tree = subprocess.check_output(['git', 'rev-parse', plan['candidate_tag'] + '^{tree}'], cwd=ROOT, text=True).strip()
        if candidate_tree != plan['tree']: raise ValueError('Production differs from the published candidate')
        validate_release(candidate, plan['candidate_tag'], candidate_commit)
        if not candidate.get('prerelease'): raise ValueError('Production requires a published RC')
    with tempfile.TemporaryDirectory(prefix='canonical-release-') as name:
        folder = Path(name)
        canonical = versioned_release(github, plan, artifacts, folder)
        alias = 'agent-test-latest' if plan['channel'] == 'test' else 'agent-latest'
        current = find_release(github, alias)
        expected = {a['name']: a['digest'] for a in canonical['assets']}
        if current and current.get('target_commitish') == plan['commit'] and not current.get('draft') and current.get('prerelease') == (plan['channel'] == 'test') and {
                a['name']: a.get('digest') for a in current.get('assets', [])} == expected:
            reserve_tag(github, alias, plan['commit'])
            validate_release(current, alias, plan['commit'])
            return
        if current: github.request('releases/' + str(current['id']), 'DELETE')
        if github.request('git/ref/tags/' + alias, missing=True):
            github.request('git/refs/tags/' + alias, 'DELETE')
        reserve_tag(github, alias, plan['commit'])
        rolling = github.request('releases', 'POST', {'tag_name': alias, 'target_commitish': plan['commit'],
            'name': 'Relay Agent ' + plan['release_version'] + (' (test-agent)' if plan['channel'] == 'test' else ''),
            'body': f"Canonical release: {plan['tag']}. Application version: {plan['version']}.",
            'draft': True, 'prerelease': plan['channel'] == 'test', 'make_latest': 'false'})
        github.upload(alias, [folder / name for name in NAMES])
        prepared = github.request('releases/' + str(rolling['id']))
        if len(prepared.get('assets', [])) != len(NAMES) or any(a.get('state') != 'uploaded' for a in prepared['assets']) or {
                a['name']: a.get('digest') for a in prepared['assets']} != expected:
            raise ValueError('Prepared channel alias differs from the canonical release')
        rolling = github.request('releases/' + str(rolling['id']), 'PATCH', {'draft': False, 'make_latest': 'false'})
        validate_release(rolling, alias, plan['commit'])
        if {a['name']: a['digest'] for a in rolling['assets']} != expected:
            raise ValueError('Channel alias differs from the canonical release')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifacts', type=Path, default=ROOT / 'outputs')
    parser.add_argument('--repository', default=os.getenv('GITHUB_REPOSITORY', 'aske312/agent-relay'))
    args = parser.parse_args()
    plan = {key: os.environ['PLAN_' + key.upper()] for key in ('version', 'release_version', 'channel', 'commit', 'tree', 'candidate_tag', 'tag')}
    publish(GitHub(args.repository), plan, args.artifacts)
    print('Immutable release and channel alias verified: ' + plan['release_version'])
