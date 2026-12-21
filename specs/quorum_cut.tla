---- MODULE quorum_cut ----
(***************************************************************************)
(* quorum.tla from five devices of one roster and two writes cut short: a  *)
(* commit's final (gen 3, tree 2) on two devices, then the next open's     *)
(* claim (gen 3, tree 1) on a third. Only opens from there, at most two    *)
(* devices lost at a time (what five tolerate). (The code writes devices   *)
(* in slot order, so a write cut by a crash alone is on the first slots:   *)
(* this start takes a write of the final that failed on slot 0 as well.)  *)
(*                                                                         *)
(* What LevelLeans is for, over one roster: an open that cannot read a     *)
(* fourth device counts the final possible and mounts it; claiming at      *)
(* once, its claim at 4 cut on one device, it leaves that claim above the  *)
(* next open's, which cannot read that device, takes 2, and once           *)
(* acknowledged at 3 frees tree 2. The device back and two others lost,    *)
(* the claim at 4 is possible again, and the open mounts tree 2.           *)
(* quorum_five.cfg does not reach it: its faults come first.               *)
(***************************************************************************)
EXTENDS quorum
CONSTANT d1, d2, d3, d4, d5,
         Failing  \* the devices that may fail, ever
CutStart(finals, claims) ==
    /\ dev_ring = [d \in Devices |-> [g \in 1..MaxGen |->
          CASE g = 1 -> 1
            [] g = 2 -> ResTwin(1)
            [] g = 3 /\ d \in finals -> FinTwin(2)
            [] g = 3 /\ d \in claims -> 1
            [] OTHER -> 0]]
    /\ dev_state = [d \in Devices |-> "ONLINE"]
    /\ coord_phase = "Idle" /\ coord_target_gen = 0 /\ coord_commit_content = 0
    /\ commits_done = MaxCommits /\ retry_count = 0 /\ next_content = 2
    /\ fault_count = 0 /\ mounted = FALSE /\ mount_wrong = FALSE
    /\ pub_gen = 1 /\ pub_content = 1 /\ mount_lost = FALSE
    /\ damaged = {} /\ mount_damaged = FALSE /\ disk = dev_ring
CutInit == CutStart({d1, d4}, {d2})
\* Two crashes and no device failing: the final on two devices, and the claim over
\* one of them, where the code's order puts it first (RivalsFirst).
OverInit == CutStart({d4}, {d1})
OverSpec == OverInit /\ [][Next]_vars
CutSpec == CutInit /\ [][Next]_vars
TwoAtATime == Cardinality(Devices \ OnlineDevices) <= 2
\* What the pool tolerates is one set of devices for good, gone or with slots
\* unread, and it takes the code's order of writes. Three that take turns, two at a
\* time, can leave two trees at one gen that no open tells apart, the settled tie
\* or not; so can one pair where an open writes before the rivals the devices that
\* hold nothing of the gen (quorum_ex5_order_buggy.cfg).
OnlyFailing == Devices \ OnlineDevices \subseteq Failing
HideableFailing(g) == { d \in OnlineDevices \cap Failing : DevGen(d) # g }
\* (Asked so, not by the CONSTRAINT alone: TLC judges the states a constraint cuts
\* off, it only goes no further from them.)
GoneFailing   == OnlyFailing => MountNotStuckGone
WithinFailing == OnlyFailing => MountNotStuckWithin
CutMaxGen == 5
====
