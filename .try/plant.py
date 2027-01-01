"""plant.py: one fault after another in what stratumd says of its end; the daemon and its socket test are built, and the test has to fail. In a checkout with build/ configured (WERROR off)."""
import pathlib, subprocess, sys, time
V = "src/cmd/stratumd/serve.c"
L = "an_end_without_a_save"
F = [
 ("clean", V, None, None, None),
 ("nobody-asks", V, "const bool unsaved = told == STM_OK && st.wedged && !st.read_only;", "const bool unsaved = false;", L),
 ("as-it-was", V, "        if (urc == STM_OK) urc = STM_EWEDGED;\n", "", L),
 ("asked-before-the-commit", V, "    const stm_status frc = stm_fs_commit(fs);\n    (void)frc;\n", "", L),
 ("for-reading-alone-too", V, " && st.wedged && !st.read_only;", " && st.wedged;", L),
 ("always", V, " && st.wedged && !st.read_only;", " && !st.read_only;", L),
 ("the-clock-goes-on", V, "    const stm_status quiet = stm_fs_set_commit_interval(fs, 0u);\n    (void)quiet; ", "   ", "clock_commits_nothing"),
 ("the-runs-own-error-only", V, "    if (rc == STM_OK) rc = urc;\n    return rc;\n}", "    return rc;\n}", L),
]
bad = 0
for name, path, old, new, leg in F:
    p = pathlib.Path(path); s = p.read_text(); t = time.time()
    if old:
        n = s.count(old)
        if n != 1: print(f"FAIL {name}: its place is there {n} times"); bad = 1; continue
        p.write_text(s.replace(old, new))
    b = subprocess.run(["cmake", "--build", "build", "--target", "stratumd", "test_9p_socket"], capture_output=True, text=True)
    if b.returncode: print(f"FAIL {name}: it does not build\n{b.stdout[-1500:]}"); bad = 1
    else:
        r = subprocess.run(["ctest", "--test-dir", "build", "-R", "^test_9p_socket$", "-V"], capture_output=True, text=True, timeout=600); out = r.stdout + r.stderr
        why = [l for l in out.splitlines() if "FAIL" in l or "assert" in l.lower()]
        if not old: ok = r.returncode == 0
        else: ok = r.returncode != 0 and any(leg in l for l in out.splitlines() if "FAIL" in l or "assert" in l.lower() or "not ok" in l)
        print(("SEEN " if old and ok else "OK " if ok else "FAIL ") + f"{name} ({time.time() - t:.0f} s) " + " | ".join(why)[:300], flush=True)
        if not ok: bad = 1; print(out[-2500:])
    p.write_text(s)
print("SUMMARY", "red" if bad else "green", len(F) - 1, "faults"); sys.exit(bad)
