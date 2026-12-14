"""Preserve runtime definitions, exact service directives and package inventory."""
import argparse
import ast
import hashlib
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]


def digest(body):
    return hashlib.sha256(body.replace(b'\r\n', b'\n')).hexdigest()


def symbols(body):
    result = []
    def visit(nodes, prefix=''):
        for node in nodes:
            if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                name = prefix + node.name
                result.append(name)
                visit(node.body, name + '.')
    visit(ast.parse(body.decode('utf-8')).body)
    return sorted(result)


def units(body):
    source = body.decode('utf-8').replace('\r\n', '\n')
    return {name: digest(text.encode()) for name, text in re.findall(
        r"cat\s*>/etc/systemd/system/([^ ]+)\s*<<'EOF'\n(.*?)\nEOF", source, re.S)}


def package_files(body):
    if 'python3 scripts/build-release.py' in body.decode():
        tree = ast.parse((ROOT/'scripts/release_metadata.py').read_text())
        return sorted(next(ast.literal_eval(node.value) for node in tree.body if isinstance(node, ast.Assign)
                           and any(isinstance(target, ast.Name) and target.id == 'FILES' for target in node.targets)))
    line = next(line for line in body.decode().splitlines() if 'tar -czf relay-agent.tar.gz' in line)
    return sorted(line.split('protocol-images/relay-agent ', 1)[1].split())


def verify(report):
    for record in report['files']:
        path = ROOT / record['path']
        if not path.is_file(): raise ValueError('Missing compatibility file: ' + record['path'])
        body = path.read_bytes()
        replacements = report.get('symbol_replacements', {}).get(record['path'], {})
        expected = {next((new+name[len(old):] for old,new in replacements.items()
                          if name == old or name.startswith(old+'.')), name)
                    for name in record.get('symbols', [])}
        if path.suffix == '.py' and expected - set(symbols(body)):
            raise ValueError('Compatibility definitions removed: ' + record['path'])
        if record.get('systemd_units') != units(body):
            raise ValueError('Service configuration changed: ' + record['path'])
    workflow = (ROOT / '.github/workflows/agent.yml').read_bytes()
    if package_files(workflow) != report['runtime_files']:
        raise ValueError('Runtime package differs from the original product')
    print(json.dumps({'source_files':len(report['files']), 'missing_files':0,
                      'removed_python_definitions':0, 'systemd_units_preserved':report['systemd_unit_count'],
                      'runtime_files':len(report['runtime_files'])}))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true', required=True)
    parser.parse_args()
    verify(json.loads((ROOT / 'compatibility-baseline.json').read_text(encoding='utf-8')))
