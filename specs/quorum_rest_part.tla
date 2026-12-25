---- MODULE quorum_rest_part ----
\* The starts of quorum_rest in pieces, each closed under renaming the devices. What is
\* reached from all starts is what is reached from each, taken together: so an invariant
\* holds of the whole when it holds of every piece. tools/tlc-release.py cuts by this.
EXTENDS quorum_rest

CONSTANTS Part, Sub

On(g) == { d \in Devices : dev_ring[d][g] # 0 }
PartOf ==
    10000 * (IF \E d \in Devices : dev_ring[d][4] = 2 THEN 1 ELSE 0)
    + 1000 * Cardinality(On(3)) + 100 * Cardinality(On(4))
    + 10 * Cardinality(On(5)) + Cardinality(On(6))
SubOf ==
    1000 * Cardinality(On(3) \cap On(4)) + 100 * Cardinality(On(4) \cap On(5))
    + 10 * Cardinality(On(5) \cap On(6)) + Cardinality(On(3) \cap On(5))

\* Sub = 9999: the part whole.
PartSpec == RestInit /\ PartOf = Part /\ (Sub = 9999 \/ SubOf = Sub) /\ [][Next]_vars

\* The starts alone, and which piece each is in.
PartStarts == RestInit /\ [][UNCHANGED vars]_vars
PartShow == PrintT(<<"piece", PartOf, SubOf>>)
====
