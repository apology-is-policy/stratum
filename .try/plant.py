"""plant.py: one fault after another in whose what a daemon bakes is; the daemon and its socket test are built, and the test has to fail. In a checkout with build/ configured (WERROR off)."""
import pathlib, subprocess, sys, time
V = "src/cmd/stratumd/serve.c"
P = "src/9p/server.c"
L = "a_baked_pool_has_the_owner"
W = "s->auth_uid, group_of_new(s, gid), &new_ino, &iv)"
F = [
 ("clean", V, None, None, None),
 ("as-it-was", V, "    if (rc == STM_OK && g_bake_owner_enabled && g_bake_owner_gid != (gid_t)-1) stm_9p_server_fix_group(srv);\n", "", L),
 ("always-fixed", P, "    return s->group_fixed ? (uint32_t)s->auth_gid : asked;", "    (void)asked; return (uint32_t)s->auth_gid;", L),
 ("also-without-a-group", V, " && g_bake_owner_gid != (gid_t)-1) stm_9p_server_fix_group", ") stm_9p_server_fix_group", L),
 ("the-user-for-the-group", P, "(uint32_t)s->auth_gid : asked", "(uint32_t)s->auth_uid : asked", L),
 ("not-for-a-file", P, (W, 0), "s->auth_uid, gid, &new_ino, &iv)", L),
 ("not-for-a-folder", P, (W, 1), "s->auth_uid, gid, &new_ino, &iv)", L),
 ("not-for-a-link", P, (W, 2), "s->auth_uid, gid, &new_ino, &iv)", L),
]
bad = 0
for name, path, old, new, leg in F:
    p = pathlib.Path(path); s = p.read_text(); t = time.time()
    if old:
        old, which, of = (*old, 3) if isinstance(old, tuple) else (old, 0, 1)
        n = s.count(old)
        if n != of: print(f"FAIL {name}: its place is there {n} times"); bad = 1; continue
        parts = s.split(old); p.write_text(old.join(parts[:which + 1]) + new + old.join(parts[which + 1:]))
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
