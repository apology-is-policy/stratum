---- MODULE gT1 ----
EXTENDS roster
Allowed == ({1} \X Dev \X {1}) \cup ({2} \X Dev \X {2}) \cup ({3} \X {2, 5} \X {3})
           \cup {<<4, 3, 3>>, <<5, 5, 4>>} \cup ({6} \X {1, 2, 3} \X {3})
Toward == /\ next_c <= 7 /\ commits = 0
          /\ \A d \in Dev, g \in 1..MaxGen : ring[d][g] # 0 => <<ring[d][g], d, g>> \in Allowed
WritesAllIn == (phase = "Down" /\ phase' # "Down") => \E X \in Rosters : PlainOpen(X)
TSpec == Init /\ [][Next /\ WritesAllIn]_vars
====
