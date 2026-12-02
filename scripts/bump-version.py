"""Usage: python3 scripts/bump-version.py patch|minor|major|X.Y.Z; then commit."""
import json
from pathlib import Path
import re
import sys

STABLE = r'(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)'


def bump_version(root, change):
    manifest_path = root/'protocol-images/relay-agent/manifest.json'
    runtime_path = root/'protocol-images/relay-agent/agent.py'
    readme_path = root/'README.md'
    manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
    before = manifest['version']
    if not re.fullmatch(STABLE,before): raise ValueError('Invalid current application version')
    version = change
    if change in ('major','minor','patch'):
        parts = list(map(int,before.split('.'))); index = ('major','minor','patch').index(change)
        parts[index] += 1
        for i in range(index+1,3): parts[i] = 0
        version = '.'.join(map(str,parts))
    if not re.fullmatch(STABLE,version or '') or tuple(map(int,version.split('.'))) <= tuple(map(int,before.split('.'))):
        raise ValueError('Choose a greater stable X.Y.Z version')
    runtime = runtime_path.read_text(encoding='utf-8')
    readme = readme_path.read_text(encoding='utf-8')
    assignment = "VERSION = '"+before+"'"
    label = '['+before+'](protocol-images/relay-agent/manifest.json)'
    if runtime.count(assignment) != 1 or readme.count(label) != 1:
        raise ValueError('Manifest, runtime and documentation versions must agree')
    manifest['version'] = version
    documents = {manifest_path:json.dumps(manifest,ensure_ascii=False,indent=2)+'\n',
                 runtime_path:runtime.replace(assignment,"VERSION = '"+version+"'",1),
                 readme_path:readme.replace(label,'['+version+'](protocol-images/relay-agent/manifest.json)',1)}
    for path, body in documents.items(): path.write_text(body,encoding='utf-8',newline='\n')
    return version


if __name__ == '__main__':
    try: print(bump_version(Path(__file__).resolve().parents[1],sys.argv[1] if len(sys.argv)>1 else ''))
    except ValueError as error: raise SystemExit(str(error)) from None
