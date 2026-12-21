---- MODULE gS1 ----
EXTENDS roster
GInit ==
    /\ ring = << <<0, 2, 0, 0, 0, 0>>, <<1, 2, 3, 0, 0, 0>>, <<1, 2, 4, 0, 0, 0>>, <<1, 2, 0, 0, 0, 0>>, <<0, 0, 3, 5, 0, 0>> >>
    /\ croster = << {1, 2, 3, 4}, {1, 2, 3, 4}, {1, 2, 3, 4, 5}, {1, 2, 3, 4}, {1, 2, 3, 4, 5}, {}, {}, {} >>
    /\ ctree = <<1, 1, 2, 1, 2, 0, 0, 0>>
    /\ next_c = 6
    /\ next_t = 3
    /\ phase = "Down"
    /\ s_roster = {1, 2, 3, 4, 5}
    /\ s_next = {1, 2, 3, 4, 5}
    /\ s_auth = 3
    /\ s_tree = 2
    /\ s_gen = 4
    /\ s_c = 5
    /\ s_fc = 3
    /\ added = {5}
    /\ adds = 1
    /\ removes = 0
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
    /\ ident = <<TRUE, TRUE, TRUE, TRUE, TRUE>>
    /\ swaps = 0
    /\ quiet = FALSE
    /\ bad_lost = FALSE
    /\ bad_damaged = FALSE
GSpec == GInit /\ [][Next]_vars
====
