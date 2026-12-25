# fa-stage.py JAR CFG CAP DIR: one stage of a long TLC run. DIR holds what the stage before left: out.txt (all output so far),
# m/ (TLC's own checkpoint), done (its exit code, once TLC has come to its end). Starts, or goes on from the checkpoint.
import os, re, subprocess, sys, time, glob, shutil
sys.path.insert(0, "tools")
import importlib.util
spec = importlib.util.spec_from_file_location("tm", "tools/tlc-matrix.py"); tm = importlib.util.module_from_spec(spec); spec.loader.exec_module(tm)
jar, cfg, cap, d = sys.argv[1], sys.argv[2], int(sys.argv[3]), os.path.abspath(sys.argv[4])
row = [r for r in tm.checked_rows() if r[0] == cfg]; assert row, cfg
c, m, exp = row[0][:3]; assert exp is None, "clean cfgs only"
meta, out, done = d + "/m", d + "/out.txt", d + "/done"
os.makedirs(meta, exist_ok=True)
if not os.path.exists(done):
    old = sorted(glob.glob(meta + "/*/queue.chkpt")); assert len(old) <= 1, old
    begun = os.path.exists(out)
    assert bool(old) == begun, ("an earlier stage left no checkpoint" if begun else "a checkpoint of nobody's")
    # TLC draws its fingerprint polynomial anew at each start and does not look at the checkpoint's: with another one every state seen is new again.
    fp = re.findall(r"with fp (\d+) and seed", open(out).read()) if begun else []; assert bool(fp) == begun and len(set(fp)) <= 1, fp
    with open(d + "/run.cfg", "w") as f: f.write(tm.judged_cfg(open("specs/" + c + ".cfg").read(), None))
    cmd = ["java", "-XX:+UseParallelGC", "-cp", jar, "tlc2.TLC", "-workers", "auto", "-checkpoint", os.environ.get("CKPT", "15"),
           "-metadir", meta] + (["-recover", os.path.dirname(old[0]), "-fp", fp[0]] if old else []) + ["-config", d + "/run.cfg", m + ".tla"]
    print("stage:", "goes on" if old else "starts", flush=True)
    with open(out, "a") as f:
        f.write("\n== stage\n"); f.flush(); t0 = time.time()
        p = subprocess.Popen(cmd, cwd="specs", stdout=f, stderr=subprocess.STDOUT)
        try: rc = p.wait(timeout=cap)
        except subprocess.TimeoutExpired: p.kill(); p.wait(); rc = None
        f.write("\n== stage ended after %d s, rc %s\n" % (time.time() - t0, rc))
    if rc is not None: open(done, "w").write(str(rc))
text = open(out).read(); st = re.findall(r"([\d,]+) distinct states found", text); starts = re.findall(r"Finished computing initial states: ([0-9,]+)", text)
secs = sum(int(x) for x in re.findall(r"== stage ended after (\d+) s", text))
if not os.path.exists(done):
    print("no verdict yet after %d s; %s" % (secs, (re.findall(r"Progress.*", text) or ["?"])[-1])); print(text[-1500:]); sys.exit(0)
ok = open(done).read() == "0" and tm.CLEAN in text and "Error:" not in text
print(f"{'ok  ' if ok else 'FAIL'} {c}.cfg  {secs:7.1f}s  {st[-1] if st else '?'} states  {'clean' if ok else tm.first_error(text)}  starts={(starts or ['?'])[-1]}")
if not ok: print(text[-6000:])
sys.exit(0 if ok else 1)
