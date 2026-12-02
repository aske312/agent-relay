"""Build the exact verified Git tree with channel metadata and reproducible bytes."""
import gzip
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile

from release_metadata import FILES, NAMES, sha256, verify_artifacts

ROOT = Path(__file__).resolve().parents[1]


def build_release(root, output, plan):
    def git(*args):
        return subprocess.check_output(['git', *args], cwd=root)
    if any(git('rev-parse', revision+'^{tree}').decode().strip() != plan['tree'] for revision in ('HEAD', plan['commit'])):
        raise ValueError('Build differs from the verified tree')
    output.mkdir(parents=True, exist_ok=True)
    with (output/NAMES[0]).open('wb') as file, gzip.GzipFile(fileobj=file, mode='wb', filename='', mtime=0) as compressed, tarfile.open(fileobj=compressed, mode='w') as archive:
        for name in sorted(FILES):
            path = 'protocol-images/relay-agent/'+name
            body = git('show', plan['commit']+':'+path)
            if name == 'manifest.json':
                manifest = json.loads(body)
                manifest.update(source_branch='test-agent' if plan['channel']=='test' else 'agent',
                                release_version=plan['release_version'], build_commit=plan['commit'], application_tree=plan['tree'])
                body = (json.dumps(manifest,ensure_ascii=False,indent=2)+'\n').encode()
            entry = tarfile.TarInfo(name); entry.size = len(body)
            entry.mode = 0o755 if git('ls-tree',plan['commit'],path).startswith(b'100755') else 0o644
            archive.addfile(entry,io.BytesIO(body))
    metadata = {key:plan[key] for key in ('release_version','commit','tree','channel')}
    metadata.update(version=plan['version'].removeprefix('v'),digest=sha256(output/NAMES[0]))
    (output/NAMES[1]).write_text(json.dumps(metadata,indent=2)+'\n',encoding='utf-8')
    verify_artifacts(output,plan)


if __name__ == '__main__':
    plan = {key:os.environ['PLAN_'+key.upper()] for key in ('version','release_version','channel','commit','tree','candidate_tag','tag')}
    build_release(ROOT,ROOT/'outputs',plan)
    print('Prepared Relay Agent '+plan['release_version'])
