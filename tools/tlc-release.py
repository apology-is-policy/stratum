#!/usr/bin/env python3
"""The RELEASE cfgs of specs/ to their end on GitHub, whose jobs end after 6 h.

  tlc-release.py pieces JAR [NAME...]    JSON for a GitHub matrix: the RELEASE cfgs (or those named), one with a
                                         PARTS line cut into the pieces of its starts, and one piece of a mutant;
                                         a piece may be named by itself
  tlc-release.py stage JAR PIECE CAP DIR CAP seconds of TLC on one piece, from its start or from the checkpoint
                                         a stage before left in DIR; exit 1 on a wrong verdict
  tlc-release.py sum JAR DIR [NAME...]   the verdicts in DIR (one PIECE.txt each) against the pieces: none
                                         missing, none wrong, no start left out

A piece is a cfg's name, or CFG@PART.SUB. A cfg that can be cut says by which module:

    \\* PARTS: quorum_rest_part

The module extends the cfg's own, takes the constants Part and Sub, and has the spec
PartSpec (the starts of one piece), the spec PartStarts (every start, no step) and
the invariant PartShow, which prints the part and the sub of each start. Only a cfg
of invariants can be cut: what holds of every reachable state holds of the whole when
it holds of each piece, a temporal property need not.

A part of fewer than 5 starts (up to symmetry) is one piece, a larger one is cut by Sub.
The pieces' starts, counted before symmetry, must add up to the whole's.
"""
import collections
import glob
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.dont_write_bytecode = True      # the import below would leave a __pycache__ in the tree
_spec = importlib.util.spec_from_file_location("tlc_matrix", os.path.join(HERE, "tlc-matrix.py"))
tm = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tm)

PARTS = re.compile(r"^[ \t]*\\\*[ \t]*PARTS:[ \t]*(\w+)[ \t]*$", re.M)
STARTS = re.compile(r"Finished computing initial states: ([\d,]+)")
WHOLE = 9999
# A piece that must fail: the cut of a mutant, judged by the mutant's EXPECT line.
MUTANT = {"quorum_rest": "quorum_rest_oneclaim_buggy@3310.9999"}


def num(s):
    return int(s.replace(",", ""))


def cfg_text(cfg):
    with open(os.path.join(tm.SPECS, cfg + ".cfg")) as f:
        return f.read()


def parts_module(cfg):
    m = PARTS.findall(cfg_text(cfg))
    if len(m) > 1:
        sys.exit(f"{cfg}.cfg: more than one PARTS line")
    return m[0] if m else None


def cut(text, spec, part=0, sub=0):
    """The cfg's text for one piece: another spec, and the two constants."""
    if re.search(r"^\s*PROPERT", text, re.M):
        sys.exit("a cfg with a temporal property cannot be cut")
    text, n = re.subn(r"^SPECIFICATION[ \t]+\w+[ \t]*$", f"SPECIFICATION {spec}", text, flags=re.M)
    text, k = re.subn(r"^CONSTANTS[ \t]*$", f"CONSTANTS\n    Part = {part}\n    Sub = {sub}", text, count=1, flags=re.M)
    if (n, k) != (1, 1):
        sys.exit("a cfg to cut needs one SPECIFICATION line and a CONSTANTS line")
    return text


def run_tlc(jar, module, cfg, meta, out, cap, flags=()):
    """TLC's exit code, None at the cap. Its output is added to `out`. TLC puts a checkpoint's
    files in place one after the other, so the cap waits for one being written."""
    os.makedirs(meta, exist_ok=True)
    p = subprocess.Popen(["java", "-Djava.io.tmpdir=" + meta, "-XX:+UseParallelGC", "-cp", os.path.abspath(jar),
                          "tlc2.TLC", "-workers", "auto", "-metadir", meta, *flags, "-config", cfg, module + ".tla"],
                         cwd=tm.SPECS, stdout=out, stderr=subprocess.STDOUT)
    try:
        return p.wait(timeout=cap)
    except subprocess.TimeoutExpired:
        pass
    for _ in range(600):
        said = open(out.name).read()
        if said.count("Checkpointing of run") == said.count("Checkpointing completed") or p.poll() is not None:
            break
        time.sleep(0.5)
    if p.poll() is not None:
        return p.returncode
    p.kill()
    p.wait()
    return None


def starts(jar, cfg, module):
    """(the starts before symmetry, {(part, sub): starts up to symmetry}) of a cfg that can be cut."""
    text = cut(cfg_text(cfg), "PartStarts")
    text, n = re.subn(r"^INVARIANTS?\b[^=]*\Z", "INVARIANTS\n    PartShow\n", text, flags=re.M)
    if n != 1:
        sys.exit(f"{cfg}.cfg: its INVARIANTS must stand last to be cut")
    with tempfile.TemporaryDirectory() as d:
        with open(d + "/c.cfg", "w") as f:
            f.write(text)
        with open(d + "/out", "w") as f:
            rc = run_tlc(jar, module, d + "/c.cfg", d + "/m", f, 600)
        said = open(d + "/out").read()
    if rc != 0 or tm.CLEAN not in said:
        sys.exit(f"{cfg}.cfg: its starts could not be counted: {tm.first_error(said)}")
    seen = collections.Counter((int(a), int(b)) for a, b in re.findall(r'<<"piece", (\d+), (\d+)>>', said))
    return num(STARTS.findall(said)[-1]), seen


def pieces(jar, cfg):
    """([piece], the starts they must add up to or None)."""
    module = parts_module(cfg)
    if module is None:
        return [cfg], None
    whole, seen = starts(jar, cfg, module)
    by = collections.defaultdict(dict)
    for (part, sub), n in seen.items():
        by[part][sub] = n
    out = []
    for part, subs in sorted(by.items()):
        out += [f"{cfg}@{part}.{s}" for s in (sorted(subs) if sum(subs.values()) >= 5 else [WHOLE])]
    return out, whole


def chosen(jar, names):
    """[(name, its pieces, the starts they must add up to or None)] of the RELEASE cfgs, or of those named."""
    rel = [r[0] for r in tm.checked_rows() if r[4] is not None]
    single = [n for n in names if "@" in n]
    if set(names) - set(rel) - set(single):
        sys.exit(f"no RELEASE cfg: {' '.join(sorted(set(names) - set(rel) - set(single)))}")
    out = [(c, *pieces(jar, c)) for c in rel if not names or c in names]
    out += [(MUTANT[c], [MUTANT[c]], None) for c, _, _ in out if c in MUTANT]
    return out + [(p, [p], None) for p in single]


def cmd_pieces(jar, names):
    print(json.dumps([p for _, ps, _ in chosen(jar, names) for p in ps]))


def cmd_stage(jar, piece, cap, d):
    """d holds what the stage before left: out.txt (all output so far), m/ (TLC's
    checkpoint). A verdict is written to d/PIECE.txt, and m/ goes then."""
    cfg, _, at = piece.partition("@")
    row = [r for r in tm.checked_rows() if r[0] == cfg]
    if not row:
        sys.exit(f"no cfg {cfg}")
    _, module, exp, _, _ = row[0]
    text = tm.judged_cfg(cfg_text(cfg), exp)
    if at:
        module = parts_module(cfg) or parts_module(module) or sys.exit(f"{cfg}.cfg cannot be cut")
        part, sub = at.split(".")
        text = cut(text, "PartSpec", int(part), int(sub))
    d = os.path.abspath(d)
    meta, log = d + "/m", d + "/out.txt"
    os.makedirs(d, exist_ok=True)
    kept, begun = sorted(glob.glob(meta + "/*/queue.chkpt")), os.path.exists(log)
    if len(kept) != int(begun):
        sys.exit(f"{len(kept)} checkpoints in {d}, and {'an' if begun else 'no'} earlier stage")
    flags = ["-checkpoint", str(max(1, min(15, cap // 120)))]    # minutes
    if begun:
        # TLC draws its fingerprint polynomial anew at every start and does not compare it with
        # the checkpoint's. With another one each state it has seen counts as new.
        fps = set(re.findall(r"with fp (\d+) and seed", open(log).read()))
        if len(fps) != 1:
            sys.exit(f"the stages before ran with fp {sorted(fps)}, not with one")
        flags += ["-recover", os.path.dirname(kept[0]), "-fp", fps.pop()]
    with open(d + "/run.cfg", "w") as f:
        f.write(text)
    t0 = time.time()
    with open(log, "a") as f:
        f.write(f"\n== stage {'goes on' if begun else 'starts'}\n")
        f.flush()
        rc = run_tlc(jar, module, d + "/run.cfg", meta, f, cap, flags)
        f.write(f"\n== stage ended after {time.time() - t0:.0f} s, rc {rc}\n")
    said = open(log).read()
    secs = sum(int(x) for x in re.findall(r"== stage ended after (\d+) s", said))
    if rc is None:
        print(f"no verdict yet after {secs} s: {(re.findall(r'Progress.*', said) or ['no progress line'])[-1]}")
        return
    if exp is None:
        ok, why = rc == 0 and tm.CLEAN in said and "Error:" not in said, "clean"
    else:
        ok, why = rc != 0 and exp in said, f"stops on: {exp}"
    n = (re.findall(r"([\d,]+) distinct states found", said) or ["0"])[-1]
    k = (STARTS.findall(said) or ["0"])[-1]
    line = f"{'ok' if ok else 'FAIL'} {piece} {secs}s {num(n)} states {num(k)} starts: {why if ok else tm.first_error(said)}"
    with open(f"{d}/{piece}.txt", "w") as f:
        f.write(line + "\n")
    shutil.rmtree(meta)
    print(line if ok else said[-6000:] + "\n" + line)
    sys.exit(0 if ok else 1)


def cmd_sum(jar, d, names):
    got = {}
    for p in glob.glob(d + "/**/*.txt", recursive=True):
        m = re.match(r"(ok|FAIL) (\S+) (\d+)s (\d+) states (\d+) starts: (.*)", open(p).read())
        if m:
            got[m[2]] = (m[1] == "ok", int(m[3]), int(m[4]), int(m[5]), m[6])
    red = 0
    for c, want, whole in chosen(jar, names):
        bad = [p for p in want if p not in got or not got[p][0]]
        for p in bad:
            print(f"FAIL {p}: {got[p][4] if p in got else 'no verdict'}")
        have = [got[p] for p in want if p in got]
        n = sum(h[3] for h in have)
        lost = whole is not None and n != whole
        if lost:
            print(f"FAIL {c}: its pieces have {n} starts, the whole {whole}")
        red += bool(bad or lost)
        print(f"{'FAIL' if bad or lost else 'ok  '} {c}  {len(have)} of {len(want)} pieces, {sum(h[2] for h in have)} states,"
              f" {sum(h[1] for h in have)}s of TLC" + (f", {n} starts" if whole is not None else ""))
    sys.exit(1 if red else 0)


def main(a):
    if len(a) >= 3 and a[1] == "pieces":
        cmd_pieces(a[2], a[3:])
    elif len(a) == 6 and a[1] == "stage":
        cmd_stage(a[2], a[3], int(a[4]), a[5])
    elif len(a) >= 4 and a[1] == "sum":
        cmd_sum(a[2], a[3], a[4:])
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv)
