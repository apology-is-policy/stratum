#!/usr/bin/env python3
"""Every path a test makes lives in its own directory (stm_test_dir(), which
the runner removes when the test ends, however it ends): a string literal in
tests/ that starts with "/tmp" fails, outside the runner (tests/tharness.c)
that owns the directories. Comments are not code; a literal that only
mentions /tmp further in (a prompt's text) names no path.

A test script (tests/*.py, tests/*.sh, tools/test-*) makes its temporary
names with Python's tempfile or mktemp, in /tmp on Linux; a run killed
before its cleanup leaves them, and the runner's sweep removes one only if
its name is in the sweep's table (tharness.c g_temp_names). So a script's
temporary name missing there fails; so does one the check cannot read (no
prefix of its own, a prefix or suffix that is not a constant, a call it
cannot parse) and a "/tmp" literal in a script's code, unless its line
says why with "check-test-tmp: <reason>".

The manager's Rust (tools/stratum/src) makes a test's names in
tempfile::tempdir(), which goes when its guard drops, a panic included: a
"/tmp" string literal or a temp_dir() call there fails unless its line says
why the same way."""
import ast, bisect, pathlib, re, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
GATE = {ROOT / 'tests/tharness.c'}
RS_SRC = ROOT / 'tools/stratum/src'
RS_MIN = 10
RS_RAW = re.compile(r'b?r(#*)"')
RS_CHAR = re.compile(r"b?'(?:\\(?:u\{[0-9a-fA-F]+\}|x[0-9a-fA-F]{2}|.)|[^\\'\n])'")
RS_TEMP_DIR = re.compile(r'\btemp_dir\s*\(')
# Python's tempfile puts eight characters after the prefix.
PY_CHARS = 8
# Each tempfile call that leaves a name, and its positional parameters.
PY_CALLS = {
    'mkdtemp': ('suffix', 'prefix', 'dir'),
    'mkstemp': ('suffix', 'prefix', 'dir', 'text'),
    'mktemp': ('suffix', 'prefix', 'dir'),
    'TemporaryDirectory': ('suffix', 'prefix', 'dir'),
    'NamedTemporaryFile': ('mode', 'buffering', 'encoding', 'newline',
                           'suffix', 'prefix', 'dir'),
}
WAIVER = re.compile(r'check-test-tmp: \S')
SH_TEMPLATE = re.compile(r'mktemp (?:-d )?"\$\{TMPDIR:-/tmp\}/([^"/]*?)(X{3,})([^"/X]*)"')

def literals(src):
    """(line, text) of each string literal in code, comments skipped."""
    out, i, n, line = [], 0, len(src), 1
    while i < n:
        if src.startswith('/*', i):
            j = src.find('*/', i + 2)
            j = n if j < 0 else j + 2
            line += src.count('\n', i, j)
            i = j
        elif src.startswith('//', i):
            j = src.find('\n', i)
            i = n if j < 0 else j
        elif src[i] == "'":
            j = i + 1
            while j < n and src[j] != "'":
                j += 2 if src[j] == '\\' else 1
            i = j + 1
        elif src[i] == '"':
            j = i + 1
            while j < n and src[j] != '"':
                j += 2 if src[j] == '\\' else 1
            out.append((line, src[i + 1:j]))
            line += src.count('\n', i, j)
            i = j + 1
        else:
            if src[i] == '\n':
                line += 1
            i += 1
    return out


def uses():
    found, scanned = [], 0
    for p in sorted((ROOT / 'tests').iterdir()):
        if p.suffix not in ('.c', '.h') or p in GATE:
            continue
        scanned += 1
        for line, text in literals(p.read_text(errors='replace')):
            if re.match(r'/tmp(/|$)', text):
                found.append('%s:%d: "%s"' % (p.relative_to(ROOT), line, text))
    return found, scanned


def rs_lex(src):
    """src with comments and string literals blanked, newlines kept, and the
    (offset, text) of each string literal. A ' starts a char literal only
    where one parses; otherwise it is a lifetime."""
    out, lits, i, n = [], [], 0, len(src)
    blank = lambda t: re.sub(r'[^\n]', ' ', t)
    ident = lambda k: k > 0 and (src[k - 1].isalnum() or src[k - 1] == '_')
    while i < n:
        if src.startswith('//', i):
            j = src.find('\n', i)
            j = n if j < 0 else j
        elif src.startswith('/*', i):
            depth, j = 1, i + 2
            while j < n and depth:
                if src.startswith('/*', j):
                    depth, j = depth + 1, j + 2
                elif src.startswith('*/', j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
        elif RS_RAW.match(src, i) and not ident(i):
            m = RS_RAW.match(src, i)
            end = src.find('"' + m.group(1), m.end())
            end = n if end < 0 else end
            lits.append((m.end(), src[m.end():end]))
            j = min(n, end + 1 + len(m.group(1)))
        elif src[i] == '"' or (src.startswith('b"', i) and not ident(i)):
            start = i + 1 if src[i] == '"' else i + 2
            j = start
            while j < n and src[j] != '"':
                j += 2 if src[j] == '\\' else 1
            lits.append((start, src[start:j]))
            j += 1
        elif src[i] == "'" and RS_CHAR.match(src, i):
            j = RS_CHAR.match(src, i).end()
        else:
            out.append(src[i])
            i += 1
            continue
        out.append(blank(src[i:j]))
        i = j
    return ''.join(out), lits


def rs_uses():
    """Each "/tmp" literal and temp_dir() call in the manager's Rust whose line
    does not say why; the number of files read."""
    found, scanned = [], 0
    for p in sorted(RS_SRC.rglob('*.rs')):
        src = p.read_text()
        scanned += 1
        rel, lines = p.relative_to(ROOT), src.split('\n')
        nl = [k for k, ch in enumerate(src) if ch == '\n']
        line_of = lambda off: bisect.bisect_left(nl, off) + 1
        code, lits = rs_lex(src)
        hits = [(line_of(off), '"%s"' % text) for off, text in lits if is_tmp(text)]
        hits += [(line_of(m.start()), 'temp_dir()') for m in RS_TEMP_DIR.finditer(code)]
        found += ['%s:%d: %s' % (rel, ln, what) for ln, what in sorted(hits)
                  if not WAIVER.search(lines[ln - 1])]
    return found, scanned


def swept_names():
    """(word, chars, suffix) of each temporary name the sweep knows."""
    src = (ROOT / 'tests/tharness.c').read_text()
    m = re.search(r'g_temp_names\[\] = \{(.*?)\n\};', src, re.S)
    if not m:
        return set()
    return {(w, int(n), x) for w, n, x in
            re.findall(r'\{ "([^"]*)", (\d+), "([^"]*)" \}', m.group(1))}


def scripts():
    tests, tools = ROOT / 'tests', ROOT / 'tools'
    return sorted([p for p in tests.iterdir() if p.suffix in ('.py', '.sh')] +
                  [p for p in tools.iterdir() if p.name.startswith('test-')])


def is_tmp(text):
    return text == '/tmp' or text.startswith('/tmp/')


def in_temp_dir(node):
    """Whether a tempfile call's dir= names the temporary directory (or can
    be read as anything but a directory of the script's own)."""
    if isinstance(node, ast.Constant):
        return node.value is None or (isinstance(node.value, str) and is_tmp(node.value))
    if isinstance(node, ast.Call):
        f = node.func
        name = f.attr if isinstance(f, ast.Attribute) else getattr(f, 'id', '')
        return name in ('gettempdir', 'gettempdirb')
    return False


def py_names(p, src, out, bad):
    """The temporary names a Python script makes, and what it does that the
    check cannot read."""
    lines = src.splitlines()
    try:
        tree = ast.parse(src)
    except SyntaxError as e:
        bad.append('%s:%s: does not parse: %s' % (p, e.lineno, e.msg))
        return
    for node in ast.walk(tree):
        where = '%s:%d' % (p, getattr(node, 'lineno', 0))
        waived = 0 < getattr(node, 'lineno', 0) <= len(lines) and \
            WAIVER.search(lines[node.lineno - 1])
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and \
                is_tmp(node.value) and not waived:
            bad.append('%s: a "/tmp" literal: %r' % (where, node.value))
        if not isinstance(node, ast.Call):
            continue
        f = node.func
        name = f.attr if isinstance(f, ast.Attribute) else getattr(f, 'id', '')
        if name not in PY_CALLS:
            continue
        if any(isinstance(a, ast.Starred) for a in node.args) or \
                any(k.arg is None for k in node.keywords):
            bad.append('%s: %s with arguments the check cannot read' % (where, name))
            continue
        args = dict(zip(PY_CALLS[name], node.args))
        args.update({k.arg: k.value for k in node.keywords})
        if 'dir' in args and not in_temp_dir(args['dir']):
            continue
        word = args.get('prefix')
        suffix = args.get('suffix')
        if word is None:
            bad.append('%s: %s with no prefix of its own' % (where, name))
            continue
        if not (isinstance(word, ast.Constant) and isinstance(word.value, str)) or \
                not (suffix is None or isinstance(suffix, ast.Constant) and
                     isinstance(suffix.value, (str, type(None)))):
            bad.append('%s: %s with a prefix or suffix that is not a constant' % (where, name))
            continue
        out.append((where, (word.value, PY_CHARS,
                            suffix.value if suffix is not None and suffix.value else '')))


def sh_code(line):
    """`line` without its comment: from a "#" that starts a word, outside
    quotes."""
    quote = None
    for i, c in enumerate(line):
        if quote:
            if c == quote:
                quote = None
            elif c == '\\' and quote == '"':
                continue
        elif c in '\'"':
            quote = c
        elif c == '#' and (i == 0 or line[i - 1] in ' \t;|&('):
            return line[:i]
    return line


def sh_names(p, src, out, bad):
    """The temporary names a shell script makes, and what it does that the
    check cannot read."""
    for i, line in enumerate(src.splitlines(), 1):
        code = sh_code(line)
        where = '%s:%d' % (p, i)
        known = []
        for m in re.finditer(r'\bmktemp\b', code):
            t = SH_TEMPLATE.match(code, m.start())
            if not t or not t.group(1):
                bad.append('%s: a mktemp the check cannot read' % where)
                continue
            known.append(t.span())
            out.append((where, (t.group(1), len(t.group(2)), t.group(3))))
        for m in re.finditer(r'/tmp\b', code):
            if not any(a <= m.start() < b for a, b in known) and \
                    not WAIVER.search(line):
                bad.append('%s: a "/tmp" path' % where)


def script_names():
    """(where, (word, chars, suffix)) of each temporary name a test script
    makes in the temporary directory, and what the check cannot read."""
    out, bad = [], []
    for p in scripts():
        src = p.read_text(errors='replace')
        rel = p.relative_to(ROOT)
        if p.suffix == '.py':
            py_names(rel, src, out, bad)
        elif p.suffix == '.sh':
            sh_names(rel, src, out, bad)
        else:
            bad.append('%s: a test script the check cannot read' % rel)
    return out, bad


def main():
    found, scanned = uses()
    if scanned < 100:
        print('check-test-tmp: scanned only %d files under %s' %
              (scanned, ROOT / 'tests'))
        return 1
    if found:
        print('check-test-tmp: a test path outside the test\'s own directory '
              '(use stm_test_dir() or stm_test_path()):')
        print('\n'.join(found))
        return 1
    rs_found, rs_scanned = rs_uses()
    if rs_scanned < RS_MIN:
        print('check-test-tmp: scanned only %d files under %s' %
              (rs_scanned, RS_SRC))
        return 1
    if rs_found:
        print('check-test-tmp: a /tmp name in the manager\'s Rust (a test '
              'uses tempfile::tempdir(), which goes when it drops, a panic '
              'included; or say why with "check-test-tmp: <reason>"):')
        print('\n'.join(rs_found))
        return 1
    known, (made, unread) = swept_names(), script_names()
    if unread:
        print('check-test-tmp: a test script makes a temporary name the '
              'check cannot read, or names /tmp:')
        print('\n'.join(unread))
        return 1
    if not known or not made:
        print('check-test-tmp: read %d swept temporary names from '
              'tests/tharness.c and %d made by test scripts: expected some '
              'of each' % (len(known), len(made)))
        return 1
    unknown = ['%s: %r and %d characters%s' % (
                   where, name[0], name[1], name[2] and ', then %r' % name[2])
               for where, name in made if name not in known]
    if unknown:
        print('check-test-tmp: a test script\'s temporary name the runner\'s '
              'sweep does not know (add it to g_temp_names in '
              'tests/tharness.c):')
        print('\n'.join(unknown))
        return 1
    print('check-test-tmp: %d files, every test path is in the test\'s '
          'own directory; %d temporary names test scripts make, each one '
          'the sweep knows; %d Rust files of the manager, no /tmp name '
          'unexplained' % (scanned, len(made), rs_scanned))
    return 0


sys.exit(main())
