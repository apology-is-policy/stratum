#!/usr/bin/env python3
"""TLC from one stuck state of the roster model, under three rules at once.

run.py JAR START CAP: rule = this branch's roster.tla before the prototype
(safety invariants only: its scan is stuck at the start), proto = the
prototype (every invariant), main = main's roster.tla (safety only)."""
import concurrent.futures as cf, os, re, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
jar, start, cap = sys.argv[1], sys.argv[2], int(sys.argv[3])
def run(d):
    with tempfile.TemporaryDirectory() as m:
        try:
            r = subprocess.run(["java", "-XX:+UseSerialGC", "-Xmx4g", "-cp", jar, "tlc2.TLC", "-workers", "1",
                                "-deadlock", "-metadir", m, "-config", f"g{start}.cfg", f"g{start}.tla"],
                               cwd=f"{HERE}/{d}", capture_output=True, text=True, timeout=cap)
            return d, r.stdout + r.stderr
        except subprocess.TimeoutExpired as e:
            return d, (e.stdout or b"").decode() + "\nCAP"
bad = False
with cf.ThreadPoolExecutor(3) as ex:
    for d, o in ex.map(run, ("rule", "proto", "main")):
        v = re.findall(r"(?m)^(CAP$|Error: .*|Model checking completed\. No error.*)", o)
        n = re.findall(r"([\d,]+) distinct states found", o)
        print(f"RESULT {start} {d}: {' | '.join(v[:2]) or 'no verdict line'} ({n[-1] if n else '?'} distinct)", flush=True)
        if d == "proto" and not any(x.startswith("Model checking") for x in v): bad = True
        if not any(x.startswith("Model checking") for x in v): print(o[-14000:], flush=True)
sys.exit(1 if bad else 0)
