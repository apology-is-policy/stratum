---- MODULE quorum_rest_part ----
\* THROWAWAY: quorum_rest.tla from the initial states of one piece.
EXTENDS quorum_rest
CONSTANTS Part, Sub
On(g) == { d \in Devices : dev_ring[d][g] # 0 }
PartOf == 10000 * (IF \E d \in Devices : dev_ring[d][4] = 2 THEN 1 ELSE 0)
          + 1000 * Cardinality(On(3)) + 100 * Cardinality(On(4))
          + 10 * Cardinality(On(5)) + Cardinality(On(6))
SubOf == 1000 * Cardinality(On(3) \cap On(4)) + 100 * Cardinality(On(4) \cap On(5))
         + 10 * Cardinality(On(5) \cap On(6)) + Cardinality(On(3) \cap On(5))
PartSpec == RestInit /\ PartOf = Part /\ (Sub = 9999 \/ SubOf = Sub) /\ [][Next]_vars
WholeStart == RestInit /\ [][UNCHANGED vars]_vars
====
