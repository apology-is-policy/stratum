# mdrive.py: runs variants (name, file, old, new, suites) on TREE: `HINTS[suite]` first, one test at a time,
# the whole suite only when they all pass. A red hint is a red; a survivor has passed every whole suite.
import os, re, signal, subprocess, sys, time
signal.signal(signal.SIGTERM, lambda *a: sys.exit(143))    # so that `finally` puts the file back

def run(T, suite, only=None, limit=300):
    env = dict(os.environ)
    if only: env['STM_TEST_ONLY'] = only
    p = subprocess.Popen([T + '/build/tests/' + suite], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         text=True, errors='replace', env=env, start_new_session=True)
    try:
        out, _ = p.communicate(timeout=limit)
    except subprocess.TimeoutExpired:
        for sig in (signal.SIGTERM, signal.SIGKILL):       # the first lets a runner end its test
            try: os.killpg(p.pid, sig)
            except ProcessLookupError: break
            try: p.communicate(timeout=10); break
            except subprocess.TimeoutExpired: pass
        return ['%s TIMEOUT' % (only or suite)]
    if only and 'no test in' in out: sys.exit('NO SUCH TEST: %s in %s' % (only, suite))   # not a red
    hit = re.findall(r'^FAIL +(\S+)', out, re.M)
    if p.returncode and not hit:
        hit = ['%s rc=%d %s' % (only or suite, p.returncode, (out.strip().split('\n') or [''])[-1][:110])]
    return hit

def drive(M, HINTS, T, only):
    todo = [m for m in M if not only or m[0] in only]
    suites = sorted({t for m in todo for t in m[4]})
    b = subprocess.run(['cmake', '--build', T + '/build', '--target'] + suites, capture_output=True, text=True)
    if b.returncode: print('BASELINE DOES NOT BUILD', flush=True); return 1
    red = [h for s in suites for t in HINTS.get(s, []) for h in run(T, s, t)]
    print('BASELINE %s (%d targeted tests)' % ('RED: ' + ', '.join(red) if red else 'green',
          sum(len(HINTS.get(s, [])) for s in suites)), flush=True)
    if red: return 1
    bad = 0
    for name, f, old, new, tests in todo:
        p = T + '/' + f; src = open(p).read(); t0 = time.time()
        if src.count(old) != 1:
            print('MUTANT %-34s NOT APPLIED: %d places' % (name, src.count(old)), flush=True); bad += 1; continue
        open(p, 'w').write(src.replace(old, new))
        try:
            b = subprocess.run(['cmake', '--build', T + '/build', '--target'] + tests, capture_output=True, text=True)
            if b.returncode:
                e = [l for l in b.stdout.split('\n') if 'error' in l][:2]
                print('MUTANT %-34s DOES NOT BUILD: %s' % (name, ' | '.join(e)), flush=True); bad += 1; continue
            red, how = [], 'targeted'
            for s in tests:
                for t in HINTS.get(s, []): red += run(T, s, t)
            if not red:
                how = 'whole suite'
                for s in tests:
                    red += run(T, s, limit=900)
                    if red: break
            print('MUTANT %-34s %s (%s, %.0f s)%s' % (name, 'red' if red else 'SURVIVED', how, time.time() - t0,
                  ': ' + ', '.join(red) if red else ''), flush=True)
            bad += not red
        finally:
            open(p, 'w').write(src)
    print('MUTANTS DONE, %d to look at' % bad, flush=True)
    return bad
