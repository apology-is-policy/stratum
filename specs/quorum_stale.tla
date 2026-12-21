---- MODULE quorum_stale ----
(***************************************************************************)
(* quorum.tla from a pool an older build wrote, whose opens did not level  *)
(* (LevelLeans) and, where nothing at the gen taken could have been        *)
(* acknowledged, took the largest group there: four devices.               *)
(* - Gens 1 to 3 are tree 1's (gen 2 a reservation's stamp of it), the     *)
(*   last a claim. Before it a commit's final, tree 2 at gen 3, had        *)
(*   reached two devices and an open had taken it, two against one, and    *)
(*   claimed at 4 on d2 before it was cut. d2 did not answer the next      *)
(*   open's scan: that one took gen 2, and its claim at 3, acknowledged,   *)
(*   freed tree 2.                                                         *)
(* - Its reservation at 4, and the claim at 5 of the open after it,        *)
(*   reached d1 and d4 and not d2.                                         *)
(* So d2 holds a claim of a freed tree at 4, beside two reservations.      *)
(* Only opens and commits of the present rules from there.                 *)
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
            [] g = 3 -> 1
            [] g = 4 /\ d = d2 -> 2
            [] g = 4 /\ d \in {d1, d4} -> ResTwin(1)
            [] g = 5 /\ d \in {d1, d4} -> 1
            [] OTHER -> 0]]
    /\ dev_state = [d \in Devices |-> "ONLINE"]
    /\ coord_phase = "Idle" /\ coord_target_gen = 0 /\ coord_commit_content = 0
    /\ commits_done = 0 /\ retry_count = 0 /\ next_content = 3
    /\ fault_count = 0 /\ mounted = FALSE /\ mount_wrong = FALSE
    /\ pub_gen = 3 /\ pub_content = 1 /\ mount_lost = FALSE
    /\ damaged = {2} /\ mount_damaged = FALSE /\ disk = dev_ring
StaleSpec == StaleInit /\ [][Next]_vars
Sym2 == Permutations({d1, d4})
====
