#!/usr/bin/env python3
"""The number of tests the reference gives for a suite (docs/reference/*.md, a table
row "| `test_x` | N | ...") is the number of STM_TEST( in tests/test_x.c.

  check-test-counts.py            fails on a row that says another number
  check-test-counts.py --write    writes the numbers
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
ROW = re.compile(r'^(\| `(test_[a-z0-9_]+)(?:\.c)?` \| )(\d+)( \|)', re.M)
TEST = re.compile(r'^STM_TEST\(', re.M)


def main(write):
    bad, rows = [], 0
    for doc in sorted((ROOT / 'docs/reference').glob('*.md')):
        text = doc.read_text()

        def one(m):
            nonlocal rows
            rows += 1
            src = ROOT / 'tests' / (m[2] + '.c')
            if not src.is_file():
                bad.append(f'{doc.name}: {m[2]} has no source in tests/')
                return m[0]
            n = len(TEST.findall(src.read_text()))
            if n != int(m[3]):
                bad.append(f'{doc.name}: {m[2]} has {n} tests, the row says {m[3]}')
            return f'{m[1]}{n}{m[4]}'

        new = ROW.sub(one, text)
        if write and new != text:
            doc.write_text(new)
    print('\n'.join(bad + [f'{rows} rows, {len(bad)} wrong' + (', written' if write else '')]))
    # A pattern that finds nothing proves nothing.
    return 1 if rows < 10 or (bad and not write) else 0


sys.exit(main(sys.argv[1:] == ['--write']))
