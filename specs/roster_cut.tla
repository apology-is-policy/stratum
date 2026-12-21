---- MODULE roster_cut ----
(***************************************************************************)
(* roster.tla from a pool whose add crashed: what opens alone, each of     *)
(* them cut or not, make of it. Four devices added a fifth; the add's      *)
(* final (gen 3, tree 2, roster of five) reached devices 2 and 5. With     *)
(* CutClaim the old roster's open has crashed too, its claim, gen 3 and    *)
(* tree 1, on device 3 alone.                                              *)
(*                                                                         *)
(* roster.tla's own cfgs stop at two opens, and the failures here take     *)
(* three and four from the first commit (OPEN-BUGS (em): an open that took *)
(* the final with nothing acknowledged there, its claim cut; the old       *)
(* roster's claim acknowledged a gen below, freeing the final's tree; a    *)
(* scan of devices 1, 2 and 5 that read the cut claim and mounted that     *)
(* tree). No session here commits or changes the roster.                   *)
(***************************************************************************)
EXTENDS roster

CONSTANT CutClaim

ASSUME /\ CutClaim \in BOOLEAN
       /\ Old = {1, 2, 3, 4} /\ New = {5} /\ MaxAdds = 1
       /\ MaxCommits = 0 /\ MaxRemoves = 0 /\ MaxGen >= 4

Used == IF CutClaim THEN 4 ELSE 3
CutMaxC == Used + 2 * MaxOpens
CutMaxT == 3

CutInit ==
    /\ ring = [d \in Dev |-> [g \in 1..MaxGen |->
                  CASE g < 3 /\ d \in Old            -> g
                    [] g = 3 /\ d \in {2, 5}         -> 3
                    [] g = 3 /\ d = 3 /\ CutClaim    -> 4
                    [] OTHER                         -> 0]]
    /\ ident = [d \in Dev |-> TRUE] /\ swaps = 0
    /\ croster = [c \in 1..MaxC |-> CASE c = 3     -> Dev
                                      [] c \in (1..Used) \ {3} -> Old
                                      [] OTHER     -> {}]
    /\ ctree = [c \in 1..MaxC |-> CASE c = 3     -> 2
                                    [] c \in (1..Used) \ {3} -> 1
                                    [] OTHER     -> 0]
    /\ next_c = Used + 1 /\ next_t = 3
    /\ phase = "Down" /\ s_roster = Old /\ s_next = Old /\ s_auth = 1
    /\ s_tree = 1 /\ s_gen = 3 /\ s_c = Used /\ s_fc = 3
    /\ added = {5} /\ adds = 1 /\ removes = 0 /\ opens = 0 /\ commits = 0
    /\ pub_g = 1 /\ pub_c = 1 /\ damaged = {}
    /\ faulted = {} /\ faults = 0 /\ dead = {} /\ s_dead = {} /\ back = {}
    /\ quiet = FALSE /\ bad_lost = FALSE /\ bad_damaged = FALSE

CutSpec == CutInit /\ [][Next]_vars

=============================================================================
