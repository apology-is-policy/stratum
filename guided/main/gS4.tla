---- MODULE gS4 ----
EXTENDS roster
GInit ==
    /\ ring = << <<0, 2, 3, 4, 0, 0, 0>>, <<1, 2, 3, 4, 5, 7, 0>>, <<1, 0, 0, 4, 6, 0, 0>>, <<0, 0, 3, 0, 0, 0, 0>> >>
    /\ croster = << {1, 2, 3}, {1, 2, 3}, {1, 2, 3, 4}, {1, 2, 3, 4}, {2, 3, 4}, {1, 2, 3, 4}, {2, 3, 4}, {} >>
    /\ ctree = <<1, 1, 2, 2, 3, 2, 3, 0>>
    /\ next_c = 8
    /\ next_t = 4
    /\ phase = "Down"
    /\ s_roster = {2, 3, 4}
    /\ s_next = {2, 3, 4}
    /\ s_auth = 5
    /\ s_tree = 3
    /\ s_gen = 6
    /\ s_c = 7
    /\ s_fc = 5
    /\ added = {4}
    /\ adds = 1
    /\ removes = 1
    /\ opens = 0
    /\ commits = 0
    /\ pub_g = 3
    /\ pub_c = 3
    /\ damaged = {1}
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
GSpec == GInit /\ [][Next]_vars
====
