---- MODULE gF6 ----
EXTENDS roster
GMaxC == 13
GMaxT == 4
GInit ==
    /\ ring = [d \in Dev |-> [g \in 1..MaxGen |-> IF g <= 6 THEN << <<0, 2, 0, 0, 0, 0>>, <<1, 2, 3, 4, 6, 0>>, <<1, 2, 3, 4, 0, 0>>, <<1, 0, 3, 4, 5, 7>>, <<0, 0, 0, 0, 5, 0>> >>[d][g] ELSE 0]]
    /\ croster = [c \in 1..MaxC |-> IF c <= 8 THEN << {1, 2, 3, 4}, {1, 2, 3, 4}, {1, 2, 3, 4}, {1, 2, 3, 4}, {1, 2, 3, 4, 5}, {1, 2, 3, 4}, {1, 2, 3, 4, 5}, {} >>[c] ELSE {}]
    /\ ctree = [c \in 1..MaxC |-> IF c <= 8 THEN <<1, 1, 2, 2, 3, 2, 3, 0>>[c] ELSE 0]
    /\ next_c = 8
    /\ next_t = 4
    /\ phase = "Down"
    /\ s_roster = {1, 2, 3, 4, 5}
    /\ s_next = {1, 2, 3, 4, 5}
    /\ s_auth = 5
    /\ s_tree = 3
    /\ s_gen = 6
    /\ s_c = 7
    /\ s_fc = 5
    /\ added = {5}
    /\ adds = 1
    /\ removes = 0
    /\ opens = 0
    /\ commits = 1
    /\ pub_g = 3
    /\ pub_c = 3
    /\ damaged = {1}
    /\ faulted = {}
    /\ faults = 0
    /\ dead = {}
    /\ s_dead = {}
    /\ back = {}
    /\ ident = <<TRUE, TRUE, TRUE, TRUE, TRUE>>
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
