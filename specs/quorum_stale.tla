---- MODULE quorum_stale ----
(***************************************************************************)
(* quorum.tla from a pool written before its opens levelled (LevelLeans):  *)
(* four devices. A final (gen 3, tree 2) was acknowledged on d2, d3 and    *)
(* d4 and freed tree 1; d1 kept an older open's claims of tree 1 at 3 and  *)
(* 4. The next commit's reservation, at 4, reached d2 and d3 and crashed;  *)
(* the open after it found nothing possibly acknowledged at 4, stepped     *)
(* down to tree 2 and claimed at 5 at once, on d2 and d3, and crashed.     *)
(* Levelled, gen 4 would have been tree 2's on a quorum. Only opens and    *)
(* commits of the present rules from there.                                *)
(*                                                                         *)
(* An open that levels leaves no such claim of a freed tree above another, *)
(* so from an empty pool the rules that keep an open off it have nothing   *)
(* to catch with the level on, and without it the failure lies tens of     *)
(* steps deep (quorum_free_buggy.cfg, quorum_unsure_buggy.cfg). From here  *)
(* the first open meets it: StepDown (quorum_stale_free_buggy.cfg) and     *)
(* RefuseUnsure (quorum_stale_unsure_buggy.cfg).                           *)
(***************************************************************************)
EXTENDS quorum
CONSTANT d1, d2, d3, d4
StaleInit ==
    /\ dev_ring = [d \in Devices |-> [g \in 1..MaxGen |->
          CASE g = 1 -> 1
            [] g = 2 -> ResTwin(1)
            [] g = 3 -> IF d = d1 THEN 1 ELSE 2
            [] g = 4 /\ d = d1 -> 1
            [] g = 4 /\ d \in {d2, d3} -> ResTwin(2)
            [] g = 5 /\ d \in {d2, d3} -> 2
            [] OTHER -> 0]]
    /\ dev_state = [d \in Devices |-> "ONLINE"]
    /\ coord_phase = "Idle" /\ coord_target_gen = 0 /\ coord_commit_content = 0
    /\ commits_done = 1 /\ retry_count = 0 /\ next_content = 3
    /\ fault_count = 0 /\ mounted = FALSE /\ mount_wrong = FALSE
    /\ pub_gen = 3 /\ pub_content = 2 /\ mount_lost = FALSE
    /\ damaged = {1} /\ mount_damaged = FALSE /\ disk = dev_ring
StaleSpec == StaleInit /\ [][Next]_vars
Sym2 == Permutations({d2, d3})
====
