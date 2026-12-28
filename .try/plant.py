"""bench.py REV...: bench_concurrent_write at each revision, the revisions by turns so that a machine that slows down slows all of them; the median MB/s of 7 rounds."""
import os, re, statistics, subprocess, sys
R, ROUNDS = sys.argv[1:], 7
def sh(c, **k): return subprocess.run(c, shell=True, check=True, capture_output=True, text=True, **k).stdout
for r in R:
    sh(f"git worktree add -f /tmp/b/{r} {r}")
    sh(f"cd /tmp/b/{r} && cmake -B build -S . -GNinja -DSTM_SANITIZE=off -DSTM_ENABLE_IOURING=ON -DSTM_ENABLE_PQ=OFF -DSTM_WERROR=OFF -DCMAKE_BUILD_TYPE=Release && cmake --build build --target bench_concurrent_write")
    print("built", r, flush=True)
for size, writes in ((512, 20000), (4096, 8000), (65536, 400)):
    got = {}
    for i in range(ROUNDS):
        for r in (R if i % 2 == 0 else R[::-1]):
            for n in (1, 4, 8):
                o = sh(f"/tmp/b/{r}/build/tests/bench_concurrent_write", env={**os.environ, "STM_BENCH_WRSZ": str(size), "STM_BENCH_NWRITES": str(writes), "STM_BENCH_COMMIT": str(writes * 2), "STM_BENCH_THREADS": str(n)})
                got.setdefault((n, r), []).append(float(re.search(r"^\s+\d+\s+([0-9.]+)", o, re.M)[1]))
    for n in (1, 4, 8):
        print(f"BENCH {size:6} bytes, {n} writers: " + "  ".join(f"{r} {statistics.median(got[n, r]):8.1f} ({min(got[n, r]):.1f}..{max(got[n, r]):.1f})" for r in R) + " MB/s", flush=True)
