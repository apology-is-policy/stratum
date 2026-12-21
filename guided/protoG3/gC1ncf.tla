---- MODULE gC1ncf ----
EXTENDS roster
GMaxC == 4 + 2 * MaxOpens
GMaxT == 3
CInit ==
    /\ ring = [d \in Dev |-> [g \in 1..MaxGen |-> CASE d \in Old /\ g < 3 -> g [] g = 3 /\ d \in {2, 5} -> 3 [] g = 3 /\ d = 3 -> 4 [] OTHER -> 0]]
    /\ ident = [d \in Dev |-> TRUE] /\ swaps = 0
    /\ croster = [c \in 1..MaxC |-> CASE c = 3 -> Dev [] c < 5 /\ c # 3 -> Old [] OTHER -> {}]
    /\ ctree = [c \in 1..MaxC |-> CASE c = 3 -> 2 [] c < 5 /\ c # 3 -> 1 [] OTHER -> 0]
    /\ next_c = 5 /\ next_t = 3
    /\ phase = "Down" /\ s_roster = Old /\ s_next = Old /\ s_auth = 1
    /\ s_tree = 1 /\ s_gen = 3 /\ s_c = 4 /\ s_fc = 3
    /\ added = {5} /\ adds = 1 /\ removes = 0 /\ opens = 0 /\ commits = 0
    /\ pub_g = 1 /\ pub_c = 1 /\ damaged = {}
    /\ faulted = {} /\ faults = 0 /\ dead = {} /\ s_dead = {} /\ back = {}
    /\ quiet = FALSE /\ bad_lost = FALSE /\ bad_damaged = FALSE
\* A session only opens and claims: no commit, no change (the budgets are spent).
CSpec == CInit /\ [][Next]_vars
====
