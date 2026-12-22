#!/usr/bin/env python3
"""TLC over specs/: the CI matrices derived from the files, and each cfg's verdict.

  tlc-matrix.py matrix                 JSON for a GitHub matrix: the modules with a cfg run per push,
                                       a SLOW one in a job of its own, the others some to a job
  tlc-matrix.py heavy                  JSON for a GitHub matrix: one entry per HEAVY cfg, its mode
                                       run-one, or simulate for a RELEASE cfg
  tlc-matrix.py release                each RELEASE cfg and its module, one a line
  tlc-matrix.py release JAR [CAP]      TLC on every RELEASE cfg to its end (no cap unless CAP);
                                       exit 1 on a wrong verdict
  tlc-matrix.py lint                   every cfg has a module, which has each name the cfg takes from it;
                                       its EXPECT, HEAVY and RELEASE lines are well formed
  tlc-matrix.py run JAR MODULES [CAP]  TLC on every cfg but the HEAVY of each module (one argument, spaces
                                       between); each is run whatever the others said; exit 1 on a wrong verdict
  tlc-matrix.py run-one JAR CFG [CAP]  TLC on one cfg, HEAVY or not, judged the same way
  tlc-matrix.py simulate JAR CFG SECS  TLC's random simulation of one cfg for SECS seconds:
                                       a violation fails it, and so does a run that checked
                                       no state; a mutant or witness must stop on its EXPECT
  tlc-matrix.py probe JAR [CAP]        TLC on every cfg of every module; print each verdict
                                       unjudged (how an EXPECT line is measured)

CAP is seconds per cfg: a cfg with no verdict by then has failed.

A cfg belongs to the module of its own name, else to the module named by the
longest '_'-joined prefix of its name. A cfg whose name holds "_buggy" is a
mutant: TLC must stop on the violation its EXPECT line names, in TLC's words:

    \\* EXPECT: Invariant SendBlocksKept is violated

A mutant may break several of its invariants a few states apart, and which one
TLC's workers meet first differs from run to run. So a cfg that must stop on an
invariant is run with that one and TypeOK alone; the others it lists say what
the mutant is judged beside when it is run by hand.

Any other cfg may carry one EXPECT line too: a witness that a state is
reachable, judged the same way. Without one, a cfg must end
"Model checking completed. No error has been found."
No -deadlock flag: a cfg states CHECK_DEADLOCK itself, or its module's Next
holds a Terminating step naming the states a run may stop in.

A cfg too slow for every push carries one HEAVY line saying why:

    \\* HEAVY: no verdict in 300 s on 4 cores

Each module keeps at least one clean cfg off the HEAVY list, so every push
checks its clean model at some bounds (lint enforces it).

The weekly workflow tlc-heavy.yml runs each HEAVY cfg as its own job (GitHub
allows 6 h a job). One slower than that carries a RELEASE line too, saying
how far GitHub got:

    \\* RELEASE: no verdict in 5 h 45 min on GitHub (tlc-heavy run 49492270349)

The weekly run simulates it instead (random behaviours for the job's
time: evidence, not a proof), and each release runs it to its end on a
bigger machine (tlc-matrix.py release JAR). Every cfg is run somewhere:
HEAVY and RELEASE move a cfg, they never drop it.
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
# [ \t], never \s: \s matches a newline, and a bare "EXPECT:" would take the next line.
EXPECT = re.compile(r"^[ \t]*\\\*[ \t]*EXPECT:[ \t]*(\S.*?)[ \t]*$", re.M)
EXPECT_ANY = re.compile(r"^[ \t]*\\\*[ \t]*EXPECT\b", re.M)
HEAVY = re.compile(r"^[ \t]*\\\*[ \t]*HEAVY:[ \t]*(\S.*?)[ \t]*$", re.M)
HEAVY_ANY = re.compile(r"^[ \t]*\\\*[ \t]*HEAVY\b", re.M)
RELEASE = re.compile(r"^[ \t]*\\\*[ \t]*RELEASE:[ \t]*(\S.*?)[ \t]*$", re.M)
RELEASE_ANY = re.compile(r"^[ \t]*\\\*[ \t]*RELEASE\b", re.M)

EXPECT_INV = re.compile(r"^Invariant (\w+) is violated")
# Modules whose cfgs run per push take minutes: a job each. Most of the others
# take seconds, less than a job's setup, and an account runs so many jobs at
# once: QUICK_JOBS jobs share them. A module missing here is run all the same.
SLOW = set("""allocator cas cold_rollback device_lifecycle dirent extent inode
    left_list quorum quorum_cut roster roster_cut ubcopies""".split())
QUICK_JOBS = 5
SECTIONS = set("""SPECIFICATION INIT NEXT CONSTANT CONSTANTS INVARIANT INVARIANTS
    PROPERTY PROPERTIES SYMMETRY VIEW CONSTRAINT CONSTRAINTS ACTION_CONSTRAINT
    ACTION_CONSTRAINTS CHECK_DEADLOCK ALIAS POSTCONDITION""".split())


def split_invariants(text):
    """(cfg text without its INVARIANT sections and comments, their names)."""
    rest, names, inside = [], [], False
    for line in text.splitlines():
        kept = []
        for word in line.partition("\\*")[0].split():
            if word in SECTIONS:
                inside = word in ("INVARIANT", "INVARIANTS")
                if inside:
                    continue
            (names if inside else kept).append(word)
        rest.append(" ".join(kept))
    return "\n".join(rest) + "\n", names


def judged_cfg(text, exp):
    """The cfg as it is judged: of the invariants, a cfg that must stop on one
    checks that one and TypeOK."""
    m = EXPECT_INV.match(exp or "")
    if not m:
        return text
    rest, names = split_invariants(text)
    keep = [n for n in names if n in (m.group(1), "TypeOK")]
    return rest + "INVARIANT " + " ".join(keep) + "\n"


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


CONST_BLOCK = re.compile(r"^[ \t]*CONSTANTS?\b(.*?)(?=^\s*(?:VARIABLES?|ASSUME|ASSUMPTION|CONSTANTS?"
                         r"|EXTENDS|INSTANCE|LOCAL|RECURSIVE|THEOREM|----|====|\w+(?:\([^)]*\))?\s*==)|\Z)",
                         re.M | re.S)
DEFINED = re.compile(r"^[ \t]*(?:LOCAL[ \t]+)?(\w+)[ \t]*(?:\((?:[^()=]|\([^()=]*\))*\))?[ \t]*==", re.M)


def module_names(mod, mods, seen=None):
    """What a cfg of module `mod` may name: the definitions and constants of it
    and of the specs/ modules it extends."""
    seen = set() if seen is None else seen
    if mod in seen or mod not in mods:
        return set()
    seen.add(mod)
    text = open(os.path.join(SPECS, mod + ".tla"), encoding="utf-8").read()
    text = re.sub(r"\(\*.*?\*\)", " ", text, flags=re.S)
    text = re.sub(r"\\\*.*", "", text)
    names = set(DEFINED.findall(text))
    for block in CONST_BLOCK.findall(text):
        names |= set(re.findall(r"\w+", block))
    for line in re.findall(r"^[ \t]*EXTENDS\b((?:[^\n]*,[ \t]*\n)*[^\n]*)", text, re.M):
        for m in re.findall(r"\w+", line):
            names |= module_names(m, mods, seen)
    return names


def named_by(text):
    """The names a cfg takes from its module: what it runs and checks, and both
    sides of each substitution."""
    out, section = set(), None
    for line in text.splitlines():
        line = line.partition("\\*")[0]
        out |= {n for pair in re.findall(r"(\w+)\s*<-\s*(\w+)", line) for n in pair}
        for word in line.split():
            if word in SECTIONS:
                section = word
            elif section and section not in ("CONSTANT", "CONSTANTS", "CHECK_DEADLOCK"):
                out.add(word)
    return out


def cfgs():
    """[(cfg, module, expect, heavy, release)], problems: expect is None for a
    clean cfg and "" for a mutant without exactly one EXPECT line (a problem
    too); a witness is a cfg with no "_buggy" in its name and one EXPECT line.
    heavy and release are the HEAVY and RELEASE lines' reasons, or None."""
    mods = modules()
    out, bad, known = [], [], {}
    for f in sorted(os.listdir(SPECS)):
        if not f.endswith(".cfg"):
            continue
        c = f[:-4]
        m = owner(c, mods)
        if m is None:
            bad.append(f"{f}: no module (its name is no module and starts with none)")
            continue
        text = open(os.path.join(SPECS, f)).read()
        if m not in known:
            known[m] = module_names(m, mods)
        for name in sorted(named_by(text) - known[m]):
            bad.append(f"{f}: names {name}, which its module {m} does not have")
        exp = EXPECT.findall(text)
        hv = HEAVY.findall(text)
        if len(EXPECT_ANY.findall(text)) != len(exp):
            bad.append(f"{f}: an EXPECT line needs TLC's words after 'EXPECT:'")
        for e in exp:
            inv = EXPECT_INV.match(e)
            if inv and inv.group(1) not in split_invariants(text)[1]:
                bad.append(f"{f}: its EXPECT line names {inv.group(1)}, which it does not check")
        if len(HEAVY_ANY.findall(text)) != len(hv):
            bad.append(f"{f}: a HEAVY line needs a reason after 'HEAVY:'")
        if len(hv) > 1:
            bad.append(f"{f}: more than one HEAVY line ({len(hv)})")
        heavy = hv[0] if hv else None
        rl = RELEASE.findall(text)
        if len(RELEASE_ANY.findall(text)) != len(rl):
            bad.append(f"{f}: a RELEASE line needs a reason after 'RELEASE:'")
        if len(rl) > 1:
            bad.append(f"{f}: more than one RELEASE line ({len(rl)})")
        if rl and not hv:
            bad.append(f"{f}: a RELEASE line needs a HEAVY line")
        release = rl[0] if rl else None
        if "_buggy" in c:
            if len(exp) != 1:
                bad.append(f"{f}: a mutant needs exactly one EXPECT line, has {len(exp)}")
                out.append((c, m, "", heavy, release))
                continue
            out.append((c, m, exp[0], heavy, release))
        else:
            if len(exp) > 1:
                bad.append(f"{f}: a witness needs exactly one EXPECT line, has {len(exp)}")
                continue
            out.append((c, m, exp[0] if exp else None, heavy, release))
    for mod in sorted({m for _, m, _, _, _ in out}):
        if not any(m == mod and e is None and h is None for _, m, e, h, _ in out):
            bad.append(f"{mod}: no clean cfg runs per push (each clean one is HEAVY, or it has none)")
    return out, bad


def checked_rows():
    rows, bad = cfgs()
    if bad:
        sys.exit("\n".join(bad))
    return rows


def cmd_matrix():
    mods = sorted({m for _, m, _, h, _ in checked_rows() if h is None})
    jobs = [{"job": m, "modules": m} for m in mods if m in SLOW]
    quick = [m for m in mods if m not in SLOW]
    for i in range(min(QUICK_JOBS, len(quick))):
        jobs.append({"job": f"quick {i + 1}", "modules": " ".join(quick[i::QUICK_JOBS])})
    print(json.dumps({"include": jobs}))


def cmd_heavy():
    print(json.dumps({"include": [{"cfg": c, "module": m,
                                   "mode": "simulate" if r is not None else "run-one"}
                                  for c, m, _, h, r in checked_rows()
                                  if h is not None]}))


def cmd_release():
    for c, m, _, _, r in checked_rows():
        if r is not None:
            print(f"{c} {m}")


def cmd_release_run(jar, cap):
    rel = [row for row in checked_rows() if row[4] is not None]
    fails = sum(0 if judge(jar, c, m, exp, cap) else 1 for c, m, exp, _, _ in rel)
    print(f"release: {len(rel) - fails}/{len(rel)} RELEASE cfgs as expected")
    sys.exit(1 if fails else 0)


def cmd_simulate(jar, cfg, secs):
    row = [r for r in checked_rows() if r[0] == cfg]
    if not row:
        sys.exit(f"no cfg {cfg}")
    c, m, exp, _, _ = row[0]
    text, rc, took, _ = tlc(jar, c, m, secs, ["-simulate"], exp)
    seen = re.findall(r"Progress: ([\d,]+) states checked", text)
    seen += re.findall(r"The number of states generated: ([\d,]+)", text)
    n = max((int(x.replace(",", "")) for x in seen), default=0)
    seed = re.search(r"with seed (-?\d+)", text)
    err = first_error(text)
    violated = err != "no error line and no clean end"
    if exp is not None:
        ok = rc not in (None, 0) and exp in text
        why = f"stops on: {exp}" if ok else f"wanted '{exp}', got: {err}"
    elif violated:
        ok, why = False, err
    elif n == 0:
        ok, why = False, "no Progress line: no state is known checked"
    elif rc not in (None, 0):
        ok, why = False, f"TLC exited {rc} with no violation"
    else:
        ok, why = True, "no violation"
    print(f"{'ok  ' if ok else 'FAIL'} {c}.cfg  simulated {took:7.1f}s  {n} states checked"
          f"  seed {seed.group(1) if seed else '?'}  {why}", flush=True)
    if not ok:
        print(text[-4000:])
    sys.exit(0 if ok else 1)


def cmd_lint():
    rows, bad = cfgs()
    n_mut = sum(1 for r in rows if r[2] is not None)
    n_heavy = sum(1 for r in rows if r[3] is not None)
    n_release = sum(1 for r in rows if r[4] is not None)
    per_push = {r[1] for r in rows if r[3] is None}
    for m in sorted(SLOW - per_push):
        bad.append(f"SLOW names {m}, no module with a cfg run per push")
    for b in bad:
        print(b)
    print(f"{len(rows)} cfgs ({len(rows) - n_mut} clean, {n_mut} mutants and witnesses; "
          f"{n_heavy} HEAVY, {n_release} of them RELEASE) over {len({r[1] for r in rows})} modules "
          f"({len(per_push)} run per push); {len(bad)} problems")
    sys.exit(1 if bad else 0)


def judge(jar, c, m, exp, cap):
    """Run cfg c, print its verdict line; True when TLC said what the cfg expects."""
    text, rc, secs, st = tlc(jar, c, m, cap, exp=exp)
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
        print(text[-4000:])
    return ok


def cmd_run(jar, modules, cap):
    names = modules.split()
    if not names:
        sys.exit("no module named")
    known = {r[1] for r in checked_rows()}
    if set(names) - known:
        sys.exit(f"no cfg belongs to {' '.join(sorted(set(names) - known))}")
    red = [m for m in names if not run_module(jar, m, cap)]
    if len(names) > 1:
        print(f"{len(names) - len(red)}/{len(names)} modules as expected"
              + (f"; not: {' '.join(red)}" if red else ""))
    sys.exit(1 if red else 0)


def run_module(jar, module, cap):
    """Every cfg of the module but the HEAVY; True when each said what it should."""
    mine = [r for r in checked_rows() if r[1] == module]
    light = [r for r in mine if r[3] is None]
    for c, _, _, h, _ in mine:
        if h is not None:
            print(f"skip {c}.cfg  HEAVY: {h}")
    if not light:
        print(f"every cfg of {module} is HEAVY: tlc-heavy.yml runs them")
        return False
    fails = sum(0 if judge(jar, c, m, exp, cap) else 1 for c, m, exp, _, _ in light)
    print(f"{module}: {len(light) - fails}/{len(light)} cfgs as expected"
          f" ({len(mine) - len(light)} HEAVY skipped)", flush=True)
    return fails == 0


def cmd_run_one(jar, cfg, cap):
    row = [r for r in checked_rows() if r[0] == cfg]
    if not row:
        sys.exit(f"no cfg {cfg}")
    c, m, exp, _, _ = row[0]
    sys.exit(0 if judge(jar, c, m, exp, cap) else 1)


def tlc(jar, c, m, cap, flags=(), exp=None):
    """TLC on cfg c of module m, as judged_cfg has it for `exp` (as it stands
    without one): (output, rc or None on timeout, secs, states)."""
    with tempfile.TemporaryDirectory() as meta:
        # TLC unpacks the standard modules into java.io.tmpdir under their own names:
        # in one directory, a run beside this one can read a half-written one.
        cfg = os.path.join(meta, c + ".cfg")
        with open(os.path.join(SPECS, c + ".cfg")) as src, open(cfg, "w") as dst:
            dst.write(judged_cfg(src.read(), exp))
        t0 = time.time()
        try:
            p = subprocess.run(
                ["java", "-Djava.io.tmpdir=" + meta, "-XX:+UseParallelGC", "-cp", jar,
                 "tlc2.TLC",
                 "-workers", "auto", "-metadir", meta, *flags,
                 "-config", cfg, m + ".tla"],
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
    for c, m, exp, _, _ in rows:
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
    if CLEAN in text:
        return "a clean end"
    for line in text.splitlines():
        if line.startswith("Error:") or "is violated" in line or "Deadlock reached" in line:
            return line.strip()[:200]
    return "no error line and no clean end"


def main(argv):
    if len(argv) == 2 and argv[1] == "matrix":
        cmd_matrix()
    elif len(argv) == 2 and argv[1] == "heavy":
        cmd_heavy()
    elif len(argv) == 2 and argv[1] == "release":
        cmd_release()
    elif len(argv) in (3, 4) and argv[1] == "release":
        cmd_release_run(argv[2], int(argv[3]) if len(argv) == 4 else None)
    elif len(argv) == 5 and argv[1] == "simulate":
        cmd_simulate(argv[2], argv[3], int(argv[4]))
    elif len(argv) == 2 and argv[1] == "lint":
        cmd_lint()
    elif len(argv) in (4, 5) and argv[1] == "run":
        cmd_run(argv[2], argv[3], int(argv[4]) if len(argv) == 5 else None)
    elif len(argv) in (4, 5) and argv[1] == "run-one":
        cmd_run_one(argv[2], argv[3], int(argv[4]) if len(argv) == 5 else None)
    elif len(argv) in (3, 4) and argv[1] == "probe":
        cmd_probe(argv[2], int(argv[3]) if len(argv) == 4 else None)
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv)
