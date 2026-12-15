"""Small signed delivery packages that reconstruct the exact canonical runtime."""
import ast
import base64
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
from zopfli.gzip import compress

from release_metadata import FILES, NAMES, sha256, verify_artifacts

PYTHON_FILES = ('agent.py', 'addresses.py', 'credentials.py', 'update.py')
# Match the existing controller/updater archive limit. The historical 16 KiB
# target was a download workaround, not a decoder or archive format limit.
MAX_DELIVERY = 5*1024*1024
MAX_MEMBER = 1024*1024

# Embedded in the signed installer. It reads installed base files, never executes
# patch containers, and validates every result before replacing staged sources.
RESTORE = '''import ast,hashlib,pathlib,sys
source,library=map(pathlib.Path,sys.argv[1:3])
rebuilt={}
for name in ('agent.py','addresses.py','credentials.py','update.py'):
 tree=ast.parse((source/name).read_text(encoding='utf-8'))
 fields={}
 for node in tree.body:
  if not isinstance(node,ast.Assign) or len(node.targets)!=1 or not isinstance(node.targets[0],ast.Name):raise ValueError('Invalid compact runtime')
  fields[node.targets[0].id]=ast.literal_eval(node.value)
 target=fields['DELTA_TARGET_SHA256']
 original=(library/name).read_bytes()
 digest=hashlib.sha256(original).hexdigest()
 if digest==target:result=original
 else:
  operations=fields['DELTA_BASES'].get(digest)
  if operations is None:raise ValueError('Installed runtime is not a verified update base')
  relative=fields.get('DELTA_RELATIVE',False)
  if type(relative)is not bool:raise ValueError('Invalid compact encoding')
  parts=[];size=0;offset=0
  for item in operations:
   if type(item)is int:
    pool=fields.get('DELTA_LITERALS',[])
    if type(pool)is not list or not 0<=item<len(pool) or type(pool[item])is not bytes:raise ValueError('Invalid compact literal')
    part=pool[item]
   elif isinstance(item,bytes):part=item
   else:
    start,length=item
    if type(start)is not int or type(length)is not int:raise ValueError('Invalid compact range')
    if relative:start+=offset
    if not 0<=start<=start+length<=len(original):raise ValueError('Invalid compact range')
    offset=start+length
    part=original[start:start+length]
   size+=len(part)
   if size>1024*1024:raise ValueError('Compact expansion exceeds runtime limit')
   parts.append(part)
  result=b''.join(parts)
 if len(result)>1024*1024 or hashlib.sha256(result).hexdigest()!=target:raise ValueError('Reconstructed runtime checksum mismatch')
 compile(result,name,'exec');rebuilt[name]=result
for name,result in rebuilt.items():
 (source/name).write_bytes(result)
 for cached in (source/'__pycache__').glob(pathlib.Path(name).stem+'.*.pyc'):cached.unlink()
'''


def load_bases(root):
    bases = []
    external = os.environ.get('RELAY_UPDATE_BASES_DIR')
    folder = Path(external) if external else root/'tests/fixtures/update-bases'
    paths = sorted(folder.glob('*.json' if external else '*.json.gz'))
    if not paths: raise ValueError('Verified compatibility base inventory is missing')
    for path in paths:
        value = json.loads(path.read_bytes() if external else gzip.decompress(path.read_bytes()))
        if set(value) != set(PYTHON_FILES): raise ValueError('Invalid compatibility base inventory')
        bases.append({name:base64.b64decode(value[name], validate=True) for name in PYTHON_FILES})
    tags = subprocess.check_output(['git', 'tag', '--list', 'agent-v*'], cwd=root, text=True).splitlines()
    for tag in tags:
        if not re.fullmatch(r'agent-v\d+\.\d+\.\d+(?:-rc\.[1-9]\d*)?', tag): continue
        # Controller delivery was introduced in 1.7; earlier standalone clients
        # continue to consume canonical full archives through the repository API.
        if tuple(map(int,tag.removeprefix('agent-v').split('-rc.',1)[0].split('.'))) < (1,7,0): continue
        bases.append({name:subprocess.check_output(['git','show',tag+':protocol-images/relay-agent/'+name],cwd=root)
                      for name in PYTHON_FILES})
    if not bases: raise ValueError('No verified delivery bases')
    return bases


def carrier(name, target, bases, version):
    changes = {}
    literals, indices = [], {}
    for base in bases:
        before = base[name]
        digest = hashlib.sha256(before).hexdigest()
        if digest in changes or before == target: continue
        # Relative copy positions keep repeated edits compact across supported
        # bases. The signed installer also accepts previous absolute carriers.
        operations, offset = [], 0
        for item in byte_ranges(before, target):
            if isinstance(item, bytes):
                if item not in indices:
                    indices[item] = len(literals)
                    literals.append(item)
                operations.append(indices[item])
            else:
                start, length = item
                operations.append((start-offset, length))
                offset = start+length
        changes[digest] = operations
    # Store repeated source additions once, outside the gzip window shared by
    # many supported bases. Containers remain inert Python literal assignments.
    operation = lambda value: repr(value) if type(value) is int else '('+str(value[0])+','+str(value[1])+')'
    encoded = '{'+','.join(repr(key)+':['+','.join(map(operation, values))+']' for key, values in changes.items())+'}'
    return ("VERSION = "+repr(version)+"\nDELTA_TARGET_SHA256 = "+repr(hashlib.sha256(target).hexdigest())+
            '\nDELTA_RELATIVE = True\nDELTA_LITERALS = '+repr(literals)+'\nDELTA_BASES = '+encoded+'\n').encode()


def byte_ranges(before, target):
    """Reuse verified base bytes, including moved blocks and unchanged line parts.

    Bounded candidate lists avoid quadratic matching on repetitive sources. No
    executable patch program or external decoder is delivered to old workers.
    """
    index = {}
    for offset in range(0, len(before) - 24):
        candidates = index.setdefault(before[offset:offset+24], [])
        if len(candidates) < 32: candidates.append(offset)
    result, literal, position = [], bytearray(), 0
    while position < len(target):
        longest, selected = 0, 0
        for offset in index.get(target[position:position+24], []):
            length, limit = 24, min(len(before)-offset, len(target)-position)
            while length+64 <= limit and before[offset+length:offset+length+64] == target[position+length:position+length+64]: length += 64
            while length < limit and before[offset+length] == target[position+length]: length += 1
            if length > longest: longest, selected = length, offset
        if longest >= 32:
            if literal: result.append(bytes(literal)); literal.clear()
            result.append((selected, longest)); position += longest
        else:
            literal.append(target[position]); position += 1
    if literal: result.append(bytes(literal))
    return result


def reconstruct(source, library):
    # Test the identical program embedded in the installation package.
    subprocess.run([sys.executable,'-c',RESTORE,str(source),str(library)],check=True,capture_output=True)


def build(folder, output, plan, bases):
    verify_artifacts(folder, plan)
    with tarfile.open(folder/NAMES[0], 'r:gz') as archive:
        original = {name:archive.extractfile(name).read() for name in FILES}
    compact = dict(original)
    version = plan['version'].removeprefix('v')
    for name in PYTHON_FILES: compact[name] = carrier(name, original[name], bases, version)
    marker = b"\npython3 - <<'PY_RUNTIME'\n"
    if original['install.sh'].count(marker) != 1: raise ValueError('Installer preflight boundary changed')
    shim = b"\npython3 - \"${SOURCE}\" \"${LIB}\" <<'PY_COMPACT'\n"+RESTORE.encode()+b'\nPY_COMPACT\n'
    compact['install.sh'] = original['install.sh'].replace(marker, shim+marker, 1)
    if any(len(body) > MAX_MEMBER for body in compact.values()):
        raise ValueError('Compatibility delivery member exceeds the updater expansion limit')
    output.mkdir(parents=True, exist_ok=True)
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw,mode='w') as archive:
        for name in sorted(FILES):
            entry=tarfile.TarInfo(name);entry.size=len(compact[name]);entry.mode=0o755 if name.endswith('.sh') else 0o644
            archive.addfile(entry,io.BytesIO(compact[name]))
    # Build-only compressor; the result remains ordinary gzip for old workers.
    (output/NAMES[0]).write_bytes(compress(raw.getvalue(),numiterations=30))
    if (output/NAMES[0]).stat().st_size > MAX_DELIVERY:
        raise ValueError('Compatibility delivery exceeds the 5 MiB updater archive limit: '+str((output/NAMES[0]).stat().st_size))
    metadata=json.loads((folder/NAMES[1]).read_text(encoding='utf-8'))
    metadata.update(canonical_digest=metadata['digest'], digest=sha256(output/NAMES[0]),delivery_format='delta-v1')
    (output/NAMES[1]).write_text(json.dumps(metadata,indent=2)+'\n',encoding='utf-8')
    verify_artifacts(output,plan)
    return original, compact


def verify_delivery(folder, root):
    plan=json.loads((folder/NAMES[1]).read_text(encoding='utf-8'))
    bases=load_bases(root)
    with tempfile.TemporaryDirectory(prefix='verify-compact-') as name:
        directory=Path(name)
        original,compact=build(folder,directory/'delivery',plan,bases)
        for index,base in enumerate(bases+[{key:original[key] for key in PYTHON_FILES}]):
            source,library=directory/('stage'+str(index)),directory/('base'+str(index))
            source.mkdir();library.mkdir()
            for key,body in compact.items():(source/key).write_bytes(body)
            for key,body in base.items():(library/key).write_bytes(body)
            reconstruct(source,library)
            if any((source/key).read_bytes()!=original[key] for key in PYTHON_FILES):
                raise ValueError('Compatibility reconstruction differs from canonical runtime')
        return (directory/'delivery'/NAMES[0]).stat().st_size


if __name__=='__main__':
    root=Path(__file__).resolve().parents[1]
    print('Verified compact delivery bytes: '+str(verify_delivery(root/'outputs',root)))
