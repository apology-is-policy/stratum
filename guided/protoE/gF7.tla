---- MODULE gF7 ----
EXTENDS roster
GMaxC == 11
GMaxT == 3
GInit ==
    /\ ring = [d \in Dev |-> [g \in 1..MaxGen |-> IF g <= 6 THEN << <<1, 2, 0, 0, 0, 0>>, <<1, 2, 3, 5, 0, 0>>, <<1, 2, 4, 0, 0, 0>>, <<0, 0, 0, 0, 0, 0>> >>[d][g] ELSE 0]]
    /\ croster = [c \in 1..MaxC |-> IF c <= 6 THEN <<{1, 2, 3, 4}, {1, 2, 3, 4}, {2, 3, 4}, {1, 2, 3, 4}, {2, 3, 4}, {}>>[c] ELSE {}]
    /\ ctree = [c \in 1..MaxC |-> IF c <= 6 THEN <<1, 1, 2, 1, 2, 0>>[c] ELSE 0]
    /\ next_c = 6
    /\ next_t = 3
    /\ phase = "Down"
    /\ s_roster = {2, 3, 4}
    /\ s_next = {2, 3, 4}
    /\ s_auth = 3
    /\ s_tree = 2
    /\ s_gen = 4
    /\ s_c = 5
    /\ s_fc = 3
    /\ added = {}
    /\ adds = 0
    /\ removes = 1
    /\ opens = 0
    /\ commits = 0
    /\ pub_g = 1
    /\ pub_c = 1
    /\ damaged = {}
    /\ faulted = {}
    /\ faults = 0
    /\ dead = {}
    /\ s_dead = {}
    /\ back = {}
    /\ ident = <<TRUE, TRUE, TRUE, TRUE>>
    /\ swaps = 0
    /\ quiet = FALSE
    /\ bad_lost = FALSE
    /\ bad_damaged = FALSE
WritesAsCode ==
    (phase = "Down" /\ phase' # "Down") =>
        \E X \in Rosters :
            LET un == { d \in X : d \in faulted \/ ~Placed(d) }
            IN  \/ un = {} /\ PlainOpen(X)
                \/ un # {} /\ s_dead' = un /\ DeadOpen(X)
GSpec == GInit /\ [][Next /\ WritesAsCode]_vars
====
