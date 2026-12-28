"""plant.py: puts one fault after another into Stratum's periodic commit, builds its tests, and says whether the named one fails. Runs in a checkout with build/ configured (WERROR off)."""
import pathlib, subprocess, sys, time
C, V, R = "src/fs/fs.c", "src/cmd/stratumd/serve.c", "src/cmd/stratumd/run.c"
T, D = "test_fs_commit_timer", "test_multi_stratumd_crash"
F = [
 ("clean", C, None, None, None, T),
 ("clean-daemon", C, None, None, None, D),
 ("claims-are-not-marked", C, "    fs->admit_growth  = g;\n    fs_admit_mark_locked(fs);", "    fs->admit_growth  = g;\n    fs->admit_any = true;", "knows_of_every_kind", T),
 ("nobody-is-woken", C, "    fs->dirty_since = stm_mono_ns() | 1u;       /* 0 says none */\n    pthread_cond_signal(&fs->dirty_cv);", "    fs->dirty_since = stm_mono_ns() | 1u;       /* 0 says none */", "saves_what_nobody", T),
 ("a-commit-leaves-the-mark", C, "    fs->dirty_since = 0;        /* no commit leaves bytes buffered */\n", "", "leaves_an_idle_pool", T),
 ("counts-from-the-newest-change", C, "    if (fs->dirty_since != 0u) return;\n", "", "steady_writer", T),
 ("a-read-marks", C, "            fs->admit_any     = true;   /* and no mark: a read starts no commit */", "            fs_admit_mark_locked(fs);", "no_commit_for_a_read", T),
 ("readers-shut-out", C, "    stm_status s = STM_OK;\n    stm_rwlock_rdlock(&fs->global);", "    stm_status s = STM_OK;\n    stm_rwlock_wrlock(&fs->global);", "lets_reads_go_on", T),
 ("commits-what-a-sync-took", C, "    if (fs_dirty_since(fs) == since) s = fs_press_commit(fs);", "    (void)since; s = fs_press_commit(fs);", "leaves_to_a_sync", T),
 ("no-room-is-made", C, "    return s == STM_ENOSPC ? stm_fs_commit_inner(fs, NULL, false) : s;", "    return s;", "makes_the_room", T),
 ("as-often-as-ever", C, "        else if (waits < FS_TIMER_WAITS_MAX) waits *= 2u;\n", "", "tries_a_failed_drain", T),
 ("not-tried-again", C, "        again  = stm_mono_ns() + waits * fs->timer_ns;", "        again  = UINT64_MAX;", "tries_a_failed_drain", T),
 ("bears-a-grudge", C, "        const uint64_t due = since == failed ? again : since + fs->timer_ns;", "        const uint64_t due = failed != 0u && again > since + fs->timer_ns ? again : since + fs->timer_ns;", "forgets_a_failure", T),
 ("wedges-in-silence", C, "            fs_werr_event_locked(fs, \"periodic-commit: ends", "            if (0) fs_werr_event_locked(fs, \"periodic-commit: ends", "says_that_it_wedged", T),
 ("says-it-again-and-again", C, "            pthread_mutex_unlock(&fs->werr_mu);\n            return NULL;\n", "            pthread_mutex_unlock(&fs->werr_mu);\n            usleep(1000);\n            pthread_mutex_lock(&fs->admit_mu);\n            continue;\n", "says_that_it_wedged", T),
 ("the-unmount-goes-first", C, "    fs_commit_timer_stop(fs);\n    stm_rwlock_wrlock(&fs->global);", "    stm_rwlock_wrlock(&fs->global);", "ends_with_the_mount", T),
 ("not-started", C, "    fs->timer_on = stm_quiet_thread_create(&fs->timer_tid, fs_commit_timer_main, fs) == 0;", "    (void)fs_commit_timer_main;", "", T),
 ("a-timer-for-a-read-only-pool", C, "    if (ms == 0u || atomic_load_explicit(&fs->read_only, memory_order_acquire))\n        return STM_OK;", "    if (ms == 0u) return STM_OK;", "read_only_mount", T),
 ("zero-is-an-interval", C, "    if (ms == 0u || atomic_load", "    if (atomic_load", "leaves_an_idle_pool", T),
 ("the-daemon-starts-none", V, "stm_fs_set_commit_interval(fs, opts->commit_interval_ms)", "stm_fs_set_commit_interval(fs, 0)", "keeps_what", D),
 ("the-option-does-nothing", R, "            opts.commit_interval_ms = (uint32_t)v * 1000u;\n", "", "loses_what", D),
 ("milliseconds", R, "(uint32_t)v * 1000u;", "(uint32_t)v * 1000000u;", "keeps_what", D),
 ("off-unless-told", R, "    opts.commit_interval_ms = STM_STRATUMD_DEFAULT_COMMIT_S * 1000u;\n", "", "unless_told", D),
 ("no-digit-first", R, "*arg < '0' || *arg > '9' || *end != '\\0' || v > 86400ul", "*end != '\\0' || v > 86400ul", "that_is_none", D),
 ("text-behind-it", R, "*end != '\\0' || v > 86400ul", "v > 86400ul", "that_is_none", D),
 ("too-long", R, "*end != '\\0' || v > 86400ul", "*end != '\\0'", "that_is_none", D),
 ("a-client-may-say-it", R, "if (opts.client_mode && commit_interval_set) {", "if (0) {", "that_is_none", D),
]
import concurrent.futures, os, re
k, n = (int(x) for x in (sys.argv[1] if len(sys.argv) > 1 else "0/1").split("/"))
F = F[:2] + [f for i, f in enumerate(F[2:]) if i % n == k]
env = {**os.environ, "STM_STRATUMD_BIN": os.path.abspath("build/src/cmd/stratumd/stratumd")}
def case(test, c):
    try: r = subprocess.run([f"build/tests/{test}"], env={**env, "STM_TEST_ONLY": c}, capture_output=True, text=True, timeout=200); return c, r.returncode, r.stdout + r.stderr
    except subprocess.TimeoutExpired: return c, 124, "FAIL: no end in 200 s"
bad = 0
for name, path, old, new, leg, test in F:
    p = pathlib.Path(path); s = p.read_text(); t = time.time()
    if old:
        m = s.count(old)
        if m != 1: print(f"FAIL {name}: its place is there {m} times", flush=True); bad = 1; continue
        p.write_text(s.replace(old, new))
    b = subprocess.run(["cmake", "--build", "build", "--target", "stratumd", test], capture_output=True, text=True)
    if b.returncode: print(f"FAIL {name}: it does not build\n{b.stdout[-1500:]}", flush=True); bad = 1
    else:
        cases = re.findall(r"^STM_TEST\((\w+)", pathlib.Path(f"tests/{test}.c").read_text(), re.M)
        with concurrent.futures.ThreadPoolExecutor(4) as x: res = list(x.map(lambda c: case(test, c), cases))
        red = [(c, r, o) for c, r, o in res if r != 0]
        ok = not red and len(res) > 5 and all(f"ok    {c}" in o for c, _, o in res) if not old else any(leg in c for c, _, _ in red)
        print(("SEEN " if old and ok else "OK " if ok else "FAIL ") + f"{name} ({time.time() - t:.0f} s, {len(red)} of {len(res)} red) " + " | ".join(f"{c}: " + " ".join(l.strip() for l in o.splitlines() if "FAIL /" in l)[-110:] for c, _, o in red)[:420], flush=True)
        if not ok:
            bad = 1
            for c, r, o in red: print(c, r, o[-1200:], flush=True)
    p.write_text(s)
print("SUMMARY", "red" if bad else "green", len(F) - 2, "faults"); sys.exit(bad)
