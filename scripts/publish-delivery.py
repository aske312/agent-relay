#!/usr/bin/env python3
"""Publish signed, verified packages to private Git transport refs."""
import base64
import json
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile

from release_metadata import verify_artifacts
import delivery_delta

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('delivery_updater', ROOT/'protocol-images/relay-agent/update.py')
updates = importlib.util.module_from_spec(spec)
spec.loader.exec_module(updates)


def git(*args, data=None):
    return subprocess.check_output(['git', *args], cwd=ROOT, input=data).decode().strip()


def publish(folder, plan, key, bootstrap=None):
    verify_artifacts(folder, plan)
    selected = 'test' if plan['channel'] == 'test' else 'stable'
    reference = 'refs/notes/agent-updates-'+selected
    raw = (folder/'relay-agent-version.json').read_bytes()
    with tempfile.TemporaryDirectory(prefix='release-signing-') as name:
        directory = Path(name)
        secret = directory/'key.pem'
        secret.write_text(key)
        secret.chmod(0o600)
        source = directory/'metadata'
        source.write_bytes(raw)
        signature = subprocess.check_output(['openssl', 'pkeyutl', '-sign', '-rawin',
            '-inkey', str(secret), '-in', str(source)], timeout=5)
    envelope = json.dumps({'metadata': base64.b64encode(raw).decode(),
                          'signature': base64.b64encode(signature).decode()}, separators=(',', ':')).encode()
    value = updates.signed_metadata(json.loads(envelope), selected)
    previous = git('ls-remote', 'origin', reference).split()
    previous = previous[0] if previous else ''
    if previous:
        git('fetch', '--depth=1', '--no-tags', 'origin', reference)
        previous_value = updates.signed_metadata(json.loads(git('show', 'FETCH_HEAD:metadata.json')), selected)
        before, after = map(updates.release_order, (previous_value['release_version'], value['release_version']))
        if after < before or (after == before and previous_value['digest'] != value['digest']):
            raise ValueError('Private delivery must not downgrade or replace an immutable release')
    files = [('metadata.json', envelope), ('relay-agent.tar.gz', (folder/'relay-agent.tar.gz').read_bytes())]
    if bootstrap is not None:
        # Fresh hosts cannot reconstruct a delta. Publish the exact canonical
        # archive with its own signature, using the same controller-only access.
        verify_artifacts(bootstrap, plan)
        full = bootstrap/'relay-agent-version.json'
        with tempfile.TemporaryDirectory(prefix='bootstrap-signing-') as name:
            secret = Path(name)/'key.pem'
            secret.write_text(key); secret.chmod(0o600)
            signature = subprocess.check_output(['openssl', 'pkeyutl', '-sign', '-rawin',
                '-inkey', str(secret), '-in', str(full)], timeout=5)
        signed = json.dumps({'metadata': base64.b64encode(full.read_bytes()).decode(),
            'signature': base64.b64encode(signature).decode()}, separators=(',', ':')).encode()
        updates.signed_metadata(json.loads(signed), selected)
        files += [('bootstrap-metadata.json', signed), ('relay-agent-bootstrap.tar.gz', (bootstrap/'relay-agent.tar.gz').read_bytes())]
    blobs = []
    for name, data in files:
        sha = git('hash-object', '-w', '--stdin', data=data)
        blobs.append(f'100644 blob {sha}\t{name}\n')
    tree = git('mktree', data=''.join(blobs).encode())
    git('config', 'user.name', 'Agent release publisher')
    git('config', 'user.email', 'agent-release@users.noreply.github.com')
    commit = git('commit-tree', tree, '-m', 'Verified '+plan['release_version'])
    # A Git compare-and-swap updates both files atomically, after publication.
    git('push', '--force-with-lease='+reference+':'+previous, 'origin', commit+':'+reference)
    return commit


if __name__ == '__main__':
    plan = {key: os.environ['PLAN_'+key.upper()] for key in
            ('version', 'release_version', 'channel', 'commit', 'tree', 'candidate_tag', 'tag')}
    with tempfile.TemporaryDirectory(prefix='compact-delivery-') as name:
        folder = Path(name)
        delivery_delta.build(ROOT/'outputs', folder, plan, delivery_delta.load_bases(ROOT))
        publish(folder, plan, os.environ['AGENT_RELEASE_SIGNING_KEY'], bootstrap=ROOT/'outputs')
    print('Private delivery package published')
