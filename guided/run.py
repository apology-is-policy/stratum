#!/usr/bin/env python3
"""run.py JAR START RULE CAP: TLC on guided/RULE/gSTART.cfg; 0 when clean."""
import os, re, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
jar, start, rule, cap = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
with tempfile.TemporaryDirectory() as m:
    try:
        r = subprocess.run(["java", "-XX:+UseParallelGC", "-cp", jar, "tlc2.TLC", "-workers", "auto", "-deadlock",
                            "-metadir", m, "-config", f"g{start}.cfg", f"g{start}.tla"],
                           cwd=f"{HERE}/{rule}", capture_output=True, text=True, timeout=cap)
        o = r.stdout + r.stderr
    except subprocess.TimeoutExpired as e:
        o = (e.stdout or b"").decode() + "\nCAP\n"
v = re.findall(r"(?m)^(CAP$|Error: .*|Model checking completed\. No error.*)", o)
n = re.findall(r"([\d,]+) distinct states found", o)
clean = any(x.startswith("Model checking") for x in v)
print(f"RESULT {start} {rule}: {' | '.join(v[:2]) or 'no verdict line'} ({n[-1] if n else '?'} distinct)")
if not clean: print(o[-24000:])
sys.exit(0 if clean else 1)
