---- MODULE quorum_stale ----
(***************************************************************************)
(* quorum.tla from a pool written before its opens levelled (LevelLeans):  *)
(* four devices, a final (gen 3, tree 2) acknowledged on d2, d3 and d4,    *)
(* which freed tree 1; d1 kept an older open's claims of tree 1 at 3 and   *)
(* 4. The session's next commit is about to begin.                         *)
(*                                                                         *)
(* The level leaves no such claim, so from an empty pool the rules that    *)
(* keep an open off it have nothing to catch with the level on, and off it *)
(* the failure lies tens of steps deep (quorum_free_buggy.cfg,             *)
(* quorum_unsure_buggy.cfg). From here each is a few opens away with the   *)
(* code's own level: StepDown (quorum_stale_free_buggy.cfg) and            *)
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
            [] OTHER -> 0]]
    /\ dev_state = [d \in Devices |-> "ONLINE"]
    /\ coord_phase = "Idle" /\ coord_target_gen = 0 /\ coord_commit_content = 0
    /\ commits_done = 1 /\ retry_count = 0 /\ next_content = 2
    /\ fault_count = 0 /\ mounted = TRUE /\ mount_wrong = FALSE
    /\ pub_gen = 3 /\ pub_content = 2 /\ mount_lost = FALSE
    /\ damaged = {1} /\ mount_damaged = FALSE /\ disk = dev_ring
StaleSpec == StaleInit /\ [][Next]_vars
Sym3 == Permutations({d2, d3, d4})
====
