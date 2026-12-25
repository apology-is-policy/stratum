# Stratum v2 formal specs

TLA+ models of load-bearing invariants. Each `<module>.tla` opens with what it
models; its cfgs are `<module>.cfg` and `<module>_<variant>.cfg`. CI runs
every cfg to its end but four, which it simulates weekly and each release
runs to its end ("Running in CI").

## The cfgs

`tools/tlc-matrix.py` judges each cfg's run (its docstring is the full rule):

- A clean cfg must end "Model checking completed. No error has been found."
- A mutant (`_buggy` in its name) carries one `\* EXPECT: <TLC's words>`
  line and must stop on that error. Any other cfg may carry one too: a
  witness that a state is reachable. A cfg whose line names an invariant is
  run with that one and `TypeOK` alone: a mutant may break several of those it
  lists, and which one TLC's workers meet first differs from run to run. So
  no run judges a "fires X only" or "Y holds" beside it in the reference:
  measure those with the cfg as it stands (`probe`).
- No `-deadlock` flag: a cfg states `CHECK_DEADLOCK` itself, or its module's
  `Next` holds a `Terminating` step naming the states a run may stop in.
- A cfg too slow for every push carries one `\* HEAVY: <why>` line; one
  too slow for a GitHub job carries a `\* RELEASE: <how far GitHub got>`
  line too. A RELEASE cfg of invariants alone may name a module that cuts its
  starts into pieces, `\* PARTS: quorum_rest_part` (`tools/tlc-release.py`).
- Each module keeps a clean cfg off the HEAVY list (lint checks it): a clean
  model too big for every push gets a smaller twin that is not, as
  `extent_small.cfg` is `extent.cfg`'s.

## Running TLC locally

CI pins TLC v1.7.4 (sha256 `936a2620...0e88`, checked in the workflows):

```
curl -fsSLo /tmp/tla2tools.jar \
    https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar
python3 tools/tlc-matrix.py lint                             # modules, EXPECT, HEAVY and RELEASE lines
python3 tools/tlc-matrix.py run /tmp/tla2tools.jar sync 900  # every cfg of sync.tla but the HEAVY
python3 tools/tlc-matrix.py run-one /tmp/tla2tools.jar quorum_pick
python3 tools/tlc-matrix.py probe /tmp/tla2tools.jar 300     # every cfg, verdicts unjudged
python3 tools/tlc-matrix.py simulate /tmp/tla2tools.jar roster_dead5 600  # random behaviours, 600 s
python3 tools/tlc-matrix.py release /tmp/tla2tools.jar       # every RELEASE cfg to its end
```

`probe` is how an EXPECT line is measured: TLC's wording differs between
releases (v1.7.4 names the violated conjunct of an invariant, and words any
temporal failure "Temporal properties were violated.").

## Running in CI

- `.github/workflows/ci.yml`, on every push: one job per module, every cfg
  but the HEAVY, at most 900 s a cfg.
- `.github/workflows/tlc-heavy.yml`, weekly on `main`, by hand, or on a push
  to `tlc-heavy/<name>`: one job per HEAVY cfg, GitHub's 6 h a job. A
  RELEASE cfg's job is TLC's random simulation (`simulate`) for that time:
  any violation fails it, but a clean simulation is evidence, not a proof.
- Before each release, every RELEASE cfg to its end (docs/PRODUCTION-PLAN.md
  T6.4): `.github/workflows/tlc-release.yml`, by hand or on a push to
  `tlc-release/<name>`, in stages of 5 h 33 min that go on from TLC's
  checkpoint; or `tlc-matrix.py release JAR` on a bigger machine, with no cap.

## SPEC-TO-CODE mapping

Specs are the source of truth for protocol-level invariants. The
implementation is an instance of the spec. The mapping from spec variables
to code structures lives in `../docs/SPEC-TO-CODE.md` and is updated in the
same change as the corresponding code.
