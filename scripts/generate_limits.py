#!/usr/bin/env python3
"""Generate a source-linked limit inventory without importing application code."""
import argparse
import ast
import operator
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / 'docs/limits.md'
OPS = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
       ast.Div: operator.truediv, ast.FloorDiv: operator.floordiv, ast.Pow: operator.pow}


def number(node, known):
    if isinstance(node, ast.Constant) and type(node.value) in (int, float):
        return node.value
    if isinstance(node, ast.Name) and node.id in known:
        return known[node.id]
    if isinstance(node, ast.BinOp) and type(node.op) in OPS:
        return OPS[type(node.op)](number(node.left, known), number(node.right, known))
    raise ValueError('not a numeric constant')


def cell(value):
    return str(value).replace('|', '&#124;').replace('\n', ' ')


def generate():
    output = ['# Лимиты анализа', '', '[← README](../README.md)', '',
              'Файл генерируется из исходников; вручную его не редактируйте.', '',
              '```sh', 'python3 scripts/generate_limits.py',
              'python3 scripts/generate_limits.py --check', '```', '',
              'Именованные пределы вычисляются из числовых выражений без импорта приложения. '
              'Для встроенных ограничений приведены выражения из кода и ссылки на строки. '
              'Байты обозначены именами `BYTES`, RSS и размерами буферов; `SECONDS` и `timeout` — секунды, '
              '`memory_mb` — МиБ. Параметры песочницы приведены по умолчанию и могут переопределяться.', '',
              'Справочник охватывает числовые константы ограничений, параметры SandboxOptions, '
              'проверки диапазонов и встроенные ограничения размеров/времени. '
              'Семантические ограничения форматов и эмуляции описаны в '
              '[типах угроз](threats.md), [Ghidra](ghidra.md) и [песочнице](sandbox.md).', '']
    for path in sorted((ROOT / 'decompai').rglob('*')):
        if path.suffix not in ('.py', '.java', '.js'):
            continue
        source = path.read_text()
        rows = set()
        if path.suffix == '.py':
            tree = ast.parse(source)
            known = {}
            for node in tree.body:
                if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                    name = node.targets[0].id
                    try:
                        value = number(node.value, known)
                        known[name] = value
                    except (ValueError, KeyError, TypeError):
                        continue
                    if re.search(r'MAX_|MIN_|LIMIT|SECONDS|BUDGET', name) and not name.startswith('JOB_OBJECT'):
                        rows.add((node.lineno, name, str(value)))
            for node in ast.walk(tree):
                if isinstance(node, ast.ClassDef) and node.name == 'SandboxOptions':
                    for field in node.body:
                        if isinstance(field, ast.AnnAssign) and field.value is not None:
                            try:
                                value = number(field.value, known)
                            except ValueError:
                                continue
                            rows.add((field.lineno, 'SandboxOptions.' + field.target.id, str(value)))
                # Preserve inline bounds verbatim instead of duplicating their values.
                if isinstance(node, (ast.Compare, ast.Subscript, ast.keyword)):
                    expr = ast.unparse(node)
                    numeric = any(isinstance(n, ast.Constant) and type(n.value) in (int, float) and abs(n.value) > 1 for n in ast.walk(node))
                    relevant = (isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Slice)) or re.search(r'len\(|size|count|timeout|memory|events|calls|limit|instructions', expr, re.I)
                    if numeric and relevant:
                        rows.add((getattr(node, 'lineno', 1), expr, 'встроенный предел'))
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in ('min', 'max'):
                    if any(isinstance(n, ast.Constant) and type(n.value) in (int, float) and n.value > 1 for n in ast.walk(node)):
                        rows.add((node.lineno, ast.unparse(node), 'ограничение диапазона'))
            for line_no, line in enumerate(source.splitlines(), 1):
                if re.search(r'GHIDRA_HEADLESS_MAXMEM|analysisTimeoutPerFile|statement_timeout|RLIMIT_(?:NOFILE|FSIZE|CPU|AS)', line):
                    rows.add((line_no, line.strip(), 'настройка ресурса'))
        else:
            for line_no, line in enumerate(source.splitlines(), 1):
                if re.search(r'\d', line) and re.search(r'\b(?:const|final)\b.*(?:MAX|LIMIT|BUDGET)|(?:size\(\)|instructions|calls|length|nodes|edges|depth)\s*[<>]=?\s*\d|Math\.min\(|decompileFunction\(|\blimit\s*=\s*\d|\.slice\(0,\s*\d', line):
                    rows.add((line_no, line.strip(), 'встроенный предел'))
        if rows:
            rel = path.relative_to(ROOT).as_posix()
            output.extend(['## ' + rel, '', '| Параметр / выражение | Значение | Источник |', '|---|---|---|'])
            for line, name, value in sorted(rows):
                output.append(f'| `{cell(name)}` | {cell(value)} | [L{line}](../{rel}#L{line}) |')
            output.append('')
    return '\n'.join(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true', help='fail if generated documentation is stale')
    args = parser.parse_args()
    content = generate()
    if args.check:
        if not TARGET.exists() or TARGET.read_text() != content:
            parser.exit(1, 'docs/limits.md устарел: выполните python3 scripts/generate_limits.py\n')
        print('docs/limits.md актуален')
    else:
        TARGET.write_text(content)
        print('Обновлён docs/limits.md')


if __name__ == '__main__':
    main()
