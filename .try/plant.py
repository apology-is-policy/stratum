"""plant.py: puts one fault after another into stratumd's --device-fd, builds the daemon and its test, and says whether the test fails. Runs in a checkout with build/ configured (WERROR off)."""
import pathlib, subprocess, sys, time
V, R = "src/cmd/stratumd/serve.c", "src/cmd/stratumd/run.c"
F = [
 ("clean", V, None, None, None),
 ("client-with-a-device", V, "    if (opts->client_mode)\n        why = \"a client", "    if (false)\n        why = \"a client", "refuses_what"),
 ("the-daemons-own-output", V, "fd <= STDERR_FILENO", "fd < 0", "refuses_what"),
 ("output-but-not-input", V, "fd <= STDERR_FILENO", "fd == STDERR_FILENO", "refuses_what"),
 ("no-regular-file", V, "!S_ISREG(st.st_mode)", "false", "refuses_what"),
 ("an-empty-file", V, "st.st_size <= 0", "false", "refuses_what"),
 ("appending", V, "else if (fl & O_APPEND)", "else if (false)", "refuses_what"),
 ("writing-alone", V, "(fl & O_ACCMODE) == O_WRONLY", "false", "refuses_what"),
 ("reading-alone", V, "!opts->read_only && (fl & O_ACCMODE) != O_RDWR", "false", "reading_alone"),
 ("read-only-is-refused-too", V, "!opts->read_only && (fl & O_ACCMODE) != O_RDWR", "(fl & O_ACCMODE) != O_RDWR", "reading_alone"),
 ("no-lock", V, "if (flock(fd, LOCK_EX | LOCK_NB) != 0) {", "if (false) {", "second_daemon"),
 ("a-shared-lock", V, "flock(fd, LOCK_EX | LOCK_NB)", "flock(fd, LOCK_SH | LOCK_NB)", "second_daemon"),
 ("a-lock-that-only-warns", V, "opts->fs_path);\n            return STM_EBUSY;\n        }\n        fprintf(stderr, \"stratumd: warning: cannot lock %s (%s), so nothing \"\n                        \"stops a second daemon opening it\\n\", opts->fs_path", "opts->fs_path);\n        }\n        fprintf(stderr, \"stratumd: warning: cannot lock %s (%s), so nothing \"\n                        \"stops a second daemon opening it\\n\", opts->fs_path", "second_daemon"),
 ("the-name-has-to-be-there", V, "    if (opts->device_fd_named) return STM_OK;\n", "", "name_is_not_opened"),
 ("the-name-is-opened", V, "stratumd_run_locked(opts, &opts->device_fd, false)", "stratumd_run_locked(opts, NULL, false)", "name_is_not_opened"),
 ("the-option-does-nothing", R, "            opts.device_fd_named = true;\n", "", "name_is_not_opened"),
 ("another-number", R, "opts.device_fd = (int)v;", "opts.device_fd = (int)v + 1;", "name_is_not_opened"),
 ("no-digit-first", R, "*arg < '0' || *arg > '9' || ", "", "refuses_what"),
 ("text-behind-it", R, "*end != '\\0' || errno != 0 || v > INT_MAX", "errno != 0 || v > INT_MAX", "refuses_what"),
 ("too-large", R, "errno != 0 || v > INT_MAX", "errno != 0", "refuses_what"),
]
P = "src/block/posix.c"
F = [f for f in F if f[0] in ("clean", "no-lock", "a-shared-lock")] + [
 ("a-lock-that-only-warns", V, "opts->fs_path);\n            return STM_EBUSY;\n        }\n#if defined(__thylacine__)", "opts->fs_path);\n        }\n#if defined(__thylacine__)", "second_daemon"),
 ("an-interrupted-flush-fails", P, "            if (errno != EINTR) return errno_to_status(errno);  \\\n", "            return errno_to_status(errno);                      \\\n", "interrupted_flush", "test_bdev"),
 ("an-interrupted-fsync-fails", P, "#else\n    FLUSH_OR_RETURN(fsync(d->fd));\n    return STM_OK;\n#endif\n}\n\n/* Whole", "#else\n    if (fsync(d->fd) == -1) return errno_to_status(errno);\n    return STM_OK;\n#endif\n}\n\n/* Whole", "interrupted_flush", "test_bdev"),
 ("an-interrupted-fdatasync-fails", P, "    FLUSH_OR_RETURN(fdatasync(d->fd));\n", "    if (fdatasync(d->fd) == -1) return errno_to_status(errno);\n", "interrupted_flush", "test_bdev"),
 ("every-error-is-asked-away", P, "if (errno != EINTR) return errno_to_status(errno);", "if (errno == 0) return errno_to_status(errno);", "interrupted_flush", "test_bdev"),
 ("clean-bdev", P, None, None, None, "test_bdev"),
]
F = [f if len(f) == 6 else (*f, "test_device_fd") for f in F]
bad = 0
for name, path, old, new, leg, test in F:
    p = pathlib.Path(path); s = p.read_text(); t = time.time()
    if old:
        n = s.count(old)
        if n != 1: print(f"FAIL {name}: its place is there {n} times"); bad = 1; continue
        p.write_text(s.replace(old, new))
    b = subprocess.run(["cmake", "--build", "build", "--target", "stratumd", test], capture_output=True, text=True)
    if b.returncode: print(f"FAIL {name}: it does not build\n{b.stdout[-1500:]}"); bad = 1
    else:
        r = subprocess.run(["ctest", "--test-dir", "build", "-R", f"^{test}$", "-V"], capture_output=True, text=True, timeout=600); out = r.stdout + r.stderr
        why = [l for l in out.splitlines() if "FAIL" in l or "assert" in l.lower()]
        if not old: ok = r.returncode == 0
        else: ok = r.returncode != 0 and any(leg in l for l in out.splitlines() if "FAIL" in l or "assert" in l.lower() or "not ok" in l)
        print(("SEEN " if old and ok else "OK " if ok else "FAIL ") + f"{name} ({time.time() - t:.0f} s) " + " | ".join(why)[:300], flush=True)
        if not ok: bad = 1; print(out[-2500:])
    p.write_text(s)
print("SUMMARY", "red" if bad else "green", len(F) - 1, "faults"); sys.exit(bad)
