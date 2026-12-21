#!/usr/bin/env python3
"""gen.py SRC: guided starts gS*.tla/.cfg from SRC's (stuck states with the
opens reset), their counters given room; and T1, main's reachability."""
import os, re, sys
src = sys.argv[1]; HERE = os.path.dirname(os.path.abspath(__file__))
FSPEC = r"""WritesAsCode ==
    (phase = "Down" /\ phase' # "Down") =>
        \E X \in Rosters :
            LET un == { d \in X : d \in faulted \/ ~Placed(d) }
            IN  \/ un = {} /\ PlainOpen(X)
                \/ un # {} /\ s_dead' = un /\ DeadOpen(X)
GSpec == GInit /\ [][Next /\ WritesAsCode]_vars"""
G, O = 11, 3                                  # MaxGen, opens from the start
for t in ("1", "2", "3", "4", "6", "7", "8"):
    m = open(f"{src}/gS{t}.tla").read(); c = open(f"{src}/gS{t}.cfg").read()
    v = lambda k: int(re.search(rf"/\\ {k} = (\d+)", m).group(1))
    k = lambda n: int(re.search(rf"(?m)^\s*{n}\s*=\s*(\d+)", c).group(1))
    left = k("MaxCommits") - v("commits") + k("MaxAdds") - v("adds") + k("MaxRemoves") - v("removes")
    nc = v("next_c") - 1 + 2 * O + 2 * left; nt = v("next_t") - 1 + left + 1
    ring = re.search(r"/\\ ring = (<<.*>>)\n", m).group(1)
    cr = re.search(r"/\\ croster = (<<.*>>)\n", m).group(1)
    ct = re.search(r"/\\ ctree = (<<.*>>)\n", m).group(1)
    n = ct.count(",") + 1; g0 = k("MaxGen")
    m = m.replace(f"/\\ ring = {ring}", f"/\\ ring = [d \\in Dev |-> [g \\in 1..MaxGen |-> IF g <= {g0} THEN {ring}[d][g] ELSE 0]]")
    m = m.replace(f"/\\ croster = {cr}", f"/\\ croster = [c \\in 1..MaxC |-> IF c <= {n} THEN {cr}[c] ELSE {{}}]")
    m = m.replace(f"/\\ ctree = {ct}", f"/\\ ctree = [c \\in 1..MaxC |-> IF c <= {n} THEN {ct}[c] ELSE 0]")
    m = m.replace("EXTENDS roster\n", f"EXTENDS roster\nGMaxC == {nc}\nGMaxT == {nt}\n")
    c = re.sub(r"(?m)^(\s*MaxGen\s*=\s*)\d+", rf"\g<1>{G}", c)
    c = re.sub(r"(?m)^(\s*MaxOpens\s*=\s*)\d+", rf"\g<1>{O}", c)
    c = c.replace("CONSTANTS\n", "CONSTANTS\n    MaxC <- GMaxC\n    MaxT <- GMaxT\n", 1)
    safe = re.sub(r"(?m)^[ \t]*(ScanNotStuck|ScanAnswersCurrent)[ \t]*\n?", "", c)
    for d, cfg in (("rule", safe), ("protoE", c)):
        open(f"{HERE}/{d}/gS{t}.tla", "w").write(m); open(f"{HERE}/{d}/gS{t}.cfg", "w").write(cfg)
    # F<t>: the same start, a writing open only as the code lets one write:
    # every device of its roster read, or every missing one declared dead
    f = m.replace(f"MODULE gS{t} ", f"MODULE gF{t} ").replace("GSpec == GInit /\\ [][Next]_vars", FSPEC)
    assert "WritesAsCode" in f
    for d, cfg in (("rule", safe), ("protoE", c)):
        open(f"{HERE}/{d}/gF{t}.tla", "w").write(f); open(f"{HERE}/{d}/gF{t}.cfg", "w").write(cfg)
# T1: from Init, four opens, only the contents the bad mount needs, and a
# writing open only through PlainOpen (the code: every device of the roster in)
T = r"""---- MODULE gT1 ----
EXTENDS roster
Allowed == ({1} \X Dev \X {1}) \cup ({2} \X Dev \X {2}) \cup ({3} \X {2, 5} \X {3})
           \cup {<<4, 3, 3>>, <<5, 5, 4>>} \cup ({6} \X {1, 2, 3} \X {3})
Toward == /\ next_c <= 7 /\ commits = 0
          /\ \A d \in Dev, g \in 1..MaxGen : ring[d][g] # 0 => <<ring[d][g], d, g>> \in Allowed
WritesAllIn == (phase = "Down" /\ phase' # "Down") => \E X \in Rosters : PlainOpen(X)
TSpec == Init /\ [][Next /\ WritesAllIn]_vars
====
"""
c = open(f"{src}/gS1.cfg").read()
c = re.sub(r"(?m)^(\s*MaxOpens\s*=\s*)\d+", r"\g<1>4", c).replace("SPECIFICATION GSpec", "SPECIFICATION TSpec\nCONSTRAINT Toward")
c = re.sub(r"(?m)^[ \t]*(ScanNotStuck|ScanAnswersCurrent)[ \t]*\n?", "", c)
for d in ("rule", "protoE", "main"):
    open(f"{HERE}/{d}/gT1.tla", "w").write(T)
    open(f"{HERE}/{d}/gT1.cfg", "w").write(re.sub(r"(?m)^[ \t]*StepDown[ \t]*=.*\n", "", c) if d == "main" else c)
