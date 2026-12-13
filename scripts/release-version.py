"""Explicit versions, optional direct production and exact-tree RC promotion."""
import argparse
import ast
import json
import os
from pathlib import Path
import re
import subprocess

STABLE = r'(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)'



def direct_production_allowed(root, revision):
    value = subprocess.run(['git', 'show', revision + ':release-policy.json'], cwd=root, capture_output=True)
    if value.returncode:
        return False
    return json.loads(value.stdout).get('allow_direct_production') is True


def release_plan(root: Path, revision='HEAD', channel='test'):
    if channel not in ('test', 'production'):
        raise ValueError('Invalid release channel')

    def git(*args):
        return subprocess.check_output(['git', *args], cwd=root, text=True, encoding='utf-8').strip()

    commit = git('rev-parse', '--verify', revision + '^{commit}')
    tree = git('rev-parse', '--verify', commit + '^{tree}')
    base = json.loads(git('show', commit + ':protocol-images/relay-agent/manifest.json'))['version']
    if not isinstance(base, str) or not re.fullmatch(STABLE, base):
        raise ValueError('Agent manifest must contain an explicit stable X.Y.Z application version')
    tree_ast = ast.parse(git('show', commit + ':protocol-images/relay-agent/agent.py'))
    runtime = next(ast.literal_eval(node.value) for node in tree_ast.body if isinstance(node, ast.Assign) and any(isinstance(target, ast.Name) and target.id == 'VERSION' for target in node.targets))
    if runtime != base:
        raise ValueError('Runtime and manifest versions differ')
    order = lambda version: tuple(map(int, version.split('.')))
    tags = git('tag', '--list', 'agent-v*').splitlines()
    stable = [tag for tag in tags if re.fullmatch('agent-v' + STABLE, tag)]
    if stable and order(base) < max(order(tag.removeprefix('agent-v')) for tag in stable):
        raise ValueError('Application version is older than a production version; use rollback instead of republishing')
    version = 'v' + base
    stable_tag = 'agent-' + version
    if stable_tag in tags and git('rev-parse', stable_tag + '^{tree}') != tree:
        raise ValueError('This application version already identifies different code; bump patch, minor or major explicitly')
    candidates = []
    for tag in tags:
        match = re.fullmatch(re.escape(stable_tag) + r'-rc\.([1-9]\d*)', tag)
        if match:
            candidates.append((int(match[1]), tag))
    matching = sorted((number, tag) for number, tag in candidates
                      if git('rev-parse', tag + '^{tree}') == tree)
    if channel == 'production':
        if stable_tag not in tags and not matching and not direct_production_allowed(root, commit):
            raise ValueError('Production requires a tested RC with exactly the same application tree')
        selected = stable_tag
        candidate = matching[-1][1] if matching else ''
        release_version = version
    else:
        number = max((number for number, _ in candidates), default=0) + 1
        selected = matching[-1][1] if matching else stable_tag + '-rc.' + str(number)
        candidate = selected
        release_version = selected.removeprefix('agent-')
    # Empty merge commits do not create a new identity for identical code.
    release_commit = git('rev-parse', selected + '^{commit}') if selected in tags else commit
    return {'version': version, 'release_version': release_version, 'channel': channel,
            'commit': release_commit, 'tree': tree, 'candidate_tag': candidate, 'tag': selected}


def release_version(root: Path, revision='HEAD'):
    return release_plan(root, revision)['version']


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--revision', default=os.getenv('GITHUB_SHA') or 'HEAD')
    parser.add_argument('--channel', choices=('test', 'production'), default='test')
    parser.add_argument('--github-output', type=Path)
    parser.add_argument('--json', action='store_true')
    args = parser.parse_args()
    try:
        plan = release_plan(Path(__file__).resolve().parents[1], args.revision, args.channel)
    except (ValueError, KeyError, subprocess.CalledProcessError) as exc:
        raise SystemExit(str(exc)) from None
    if args.github_output:
        with args.github_output.open('a', encoding='utf-8') as output:
            for key, value in plan.items():
                output.write(f'{key}={value}\n')
    print(json.dumps(plan) if args.json else plan['version'])
