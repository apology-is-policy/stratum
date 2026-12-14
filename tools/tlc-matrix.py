#!/usr/bin/env python3
"""TLC over specs/: the CI matrix derived from the files, and each cfg's verdict.

  tlc-matrix.py matrix               JSON for a GitHub matrix, one entry per module
  tlc-matrix.py lint                 every cfg has a module; every mutant names its violation
  tlc-matrix.py run JAR MODULE [CAP] TLC on every cfg of MODULE; exit 1 on a wrong verdict
  tlc-matrix.py probe JAR [CAP]      TLC on every cfg of every module; print each verdict
                                     unjudged (how an EXPECT line is measured)

A cfg belongs to the module of its own name, else to the module named by the
longest '_'-joined prefix of its name. A cfg whose name holds "_buggy" is a
mutant: TLC must stop on the violation its EXPECT line names, in TLC's words:

    \\* EXPECT: Invariant SendBlocksKept is violated

Any other cfg may carry one EXPECT line too: a witness that a state is
reachable, judged the same way. Without one, a cfg must end
"Model checking completed. No error has been found."
No -deadlock flag: a cfg states CHECK_DEADLOCK itself, or its module's Next
holds a Terminating step naming the states a run may stop in.
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import time

SPECS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "specs")
CLEAN = "Model checking completed. No error has been found."
EXPECT = re.compile(r"^\s*\\\*\s*EXPECT:\s*(\S.*?)\s*$", re.M)


def modules():
    return {f[:-4] for f in os.listdir(SPECS) if f.endswith(".tla")}


def owner(cfg, mods):
    if cfg in mods:
        return cfg
    parts = cfg.split("_")
    for i in range(len(parts) - 1, 0, -1):
        p = "_".join(parts[:i])
        if p in mods:
            return p
    return None


def cfgs():
    """[(cfg, module, expect)], problems: expect is None for a clean cfg and
    "" for a mutant without exactly one EXPECT line (a problem too); a
    witness is a cfg with no "_buggy" in its name and one EXPECT line."""
    mods = modules()
    out, bad = [], []
    for f in sorted(os.listdir(SPECS)):
        if not f.endswith(".cfg"):
            continue
        c = f[:-4]
        m = owner(c, mods)
        if m is None:
            bad.append(f"{f}: no module (its name is no module and starts with none)")
            continue
        text = open(os.path.join(SPECS, f)).read()
        exp = EXPECT.findall(text)
        if "_buggy" in c:
            if len(exp) != 1:
                bad.append(f"{f}: a mutant needs exactly one EXPECT line, has {len(exp)}")
                out.append((c, m, ""))
                continue
            out.append((c, m, exp[0]))
        else:
            if len(exp) > 1:
                bad.append(f"{f}: a witness needs exactly one EXPECT line, has {len(exp)}")
                continue
            out.append((c, m, exp[0] if exp else None))
    return out, bad


def cmd_matrix():
    rows, bad = cfgs()
    if bad:
        sys.exit("\n".join(bad))
    mods = sorted({m for _, m, _ in rows})
    print(json.dumps({"include": [{"module": m} for m in mods]}))


def cmd_lint():
    rows, bad = cfgs()
    for b in bad:
        print(b)
    n_mut = sum(1 for r in rows if r[2] is not None)
    print(f"{len(rows)} cfgs ({len(rows) - n_mut} clean, {n_mut} mutants and witnesses) over "
          f"{len({r[1] for r in rows})} modules; {len(bad)} problems")
    sys.exit(1 if bad else 0)


def cmd_run(jar, module, cap):
    rows, bad = cfgs()
    if bad:
        sys.exit("\n".join(bad))
    mine = [r for r in rows if r[1] == module]
    if not mine:
        sys.exit(f"no cfg belongs to {module}")
    fails = 0
    for c, m, exp in mine:
        text, rc, secs, st = tlc(jar, c, m, cap)
        if rc is None:
            ok, why = False, f"no verdict in {cap}s"
        elif exp is None:
            ok = rc == 0 and CLEAN in text
            why = "clean" if ok else first_error(text)
        else:
            ok = rc != 0 and exp in text
            why = f"stops on: {exp}" if ok else f"wanted '{exp}', got: {first_error(text)}"
        print(f"{'ok  ' if ok else 'FAIL'} {c}.cfg  {secs:7.1f}s  {st} states  {why}", flush=True)
        if not ok:
            fails += 1
            print(text[-4000:])
    print(f"{module}: {len(mine) - fails}/{len(mine)} cfgs as expected")
    sys.exit(1 if fails else 0)


def tlc(jar, c, m, cap):
    """TLC on cfg c of module m: (output, rc or None on timeout, secs, states)."""
    with tempfile.TemporaryDirectory() as meta:
        t0 = time.time()
        try:
            p = subprocess.run(
                ["java", "-XX:+UseParallelGC", "-cp", jar, "tlc2.TLC",
                 "-workers", "auto", "-metadir", meta,
                 "-config", c + ".cfg", m + ".tla"],
                cwd=SPECS, capture_output=True, text=True, timeout=cap)
            text, rc = p.stdout + p.stderr, p.returncode
        except subprocess.TimeoutExpired as e:
            text = (e.stdout or b"").decode() if isinstance(e.stdout, bytes) else (e.stdout or "")
            rc = None
        secs = time.time() - t0
    states = re.findall(r"([\d,]+) distinct states found", text)
    return text, rc, secs, states[-1] if states else "?"


def cmd_probe(jar, cap):
    rows, bad = cfgs()
    nomod = [b for b in bad if "no module" in b]
    if nomod:
        sys.exit("\n".join(nomod))
    for c, m, exp in rows:
        text, rc, secs, st = tlc(jar, c, m, cap)
        if rc is None:
            why = f"no verdict in {cap}s"
        elif rc == 0 and CLEAN in text:
            why = "clean"
        else:
            why = first_error(text)
        kind = "clean" if exp is None else "mutant"
        print(f"{c}\t{m}\t{kind}\trc={rc}\t{secs:.1f}s\tstates={st}\t{why}", flush=True)


def first_error(text):
    for line in text.splitlines():
        if line.startswith("Error:") or "is violated" in line or "Deadlock reached" in line:
            return line.strip()[:200]
    return "no error line and no clean end"


def main(argv):
    if len(argv) == 2 and argv[1] == "matrix":
        cmd_matrix()
    elif len(argv) == 2 and argv[1] == "lint":
        cmd_lint()
    elif len(argv) in (4, 5) and argv[1] == "run":
        cmd_run(argv[2], argv[3], int(argv[4]) if len(argv) == 5 else None)
    elif len(argv) in (3, 4) and argv[1] == "probe":
        cmd_probe(argv[2], int(argv[3]) if len(argv) == 4 else None)
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv)
