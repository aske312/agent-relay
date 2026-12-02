"""Validate release identity and payloads before publication."""
import ast
import hashlib
import json
from pathlib import Path
import re
import tarfile

REPOSITORY = 'aske312/agent-relay'
NAMES = ('relay-agent.tar.gz', 'relay-agent-version.json')
FILES = {'agent.py', 'addresses.py', 'credentials.py', 'manifest.json', 'install.sh', 'uninstall.sh', 'update.py'}


def sha256(path):
    with Path(path).open('rb') as source:
        return 'sha256:' + hashlib.file_digest(source, 'sha256').hexdigest()


def verify_artifacts(folder, plan):
    metadata = json.loads((folder/NAMES[1]).read_text(encoding='utf-8'))
    expected = {'version':plan['version'].removeprefix('v'), 'release_version':plan['release_version'],
                'commit':plan['commit'], 'tree':plan['tree'], 'channel':plan['channel']}
    if any(metadata.get(key) != value for key, value in expected.items()):
        raise ValueError('Release metadata differs from the verified plan')
    if metadata.get('digest') != sha256(folder/NAMES[0]):
        raise ValueError('Archive checksum differs from release metadata')
    with tarfile.open(folder/NAMES[0], 'r:gz') as archive:
        members = archive.getmembers()
        if len(members) != len(FILES) or {item.name for item in members} != FILES:
            raise ValueError('Unexpected runtime files')
        if any(not item.isfile() or not 0 < item.size <= 1024*1024 for item in members):
            raise ValueError('Unsafe runtime member')
        manifest = json.loads(archive.extractfile('manifest.json').read())
        runtime = ast.parse(archive.extractfile('agent.py').read().decode('utf-8'))
        version = next(ast.literal_eval(node.value) for node in runtime.body if isinstance(node, ast.Assign)
                       and any(isinstance(target, ast.Name) and target.id == 'VERSION' for target in node.targets))
    branch = 'test-agent' if plan['channel'] == 'test' else 'agent'
    if (manifest.get('id') != 'relay-agent' or manifest.get('version') != expected['version']
            or version != expected['version'] or manifest.get('source_branch') != branch
            or manifest.get('release_version') != plan['release_version']
            or manifest.get('build_commit') != plan['commit'] or manifest.get('application_tree') != plan['tree']):
        raise ValueError('Runtime identity differs from the verified plan')


def validate_release(release, tag, commit):
    if (not isinstance(release, dict) or release.get('draft') is not False or not release.get('published_at')
            or release.get('tag_name') != tag or release.get('target_commitish') != commit):
        raise ValueError('Release is not published at the verified commit')
    assets = release.get('assets', [])
    if len(assets) != len(NAMES) or {item.get('name') for item in assets} != set(NAMES):
        raise ValueError('Release must contain the runtime and version metadata')
    for asset in assets:
        if (asset.get('state') != 'uploaded' or type(asset.get('size')) is not int or asset['size'] <= 0
                or not re.fullmatch(r'sha256:[0-9a-f]{64}', asset.get('digest', ''))
                or asset.get('browser_download_url') != f'https://github.com/{REPOSITORY}/releases/download/{tag}/'+asset['name']):
            raise ValueError('Incomplete published asset')
