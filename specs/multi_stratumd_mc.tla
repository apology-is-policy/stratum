-------------------------- MODULE multi_stratumd_mc --------------------------
\* The model of multi_stratumd. A cfg cannot write a function: TLC's cfg
\* grammar has no function constructor, and [c1 |-> 1] in TLA+ is a record
\* over the string "c1", not a function over the model value c1. The maps
\* over the cfg's model values are written here and substituted with <-.
EXTENDS multi_stratumd

CONSTANTS c1, c2, sys, m, s

MCClientUid     == [c \in {c1, c2} |-> IF c = c1 THEN 1 ELSE 2]
MCClientPattern == [c \in {c1, c2} |-> IF c = c1 THEN {m} ELSE {s}]
\* c1's pattern also names s, which only a skipped pattern check admits.
MCClientPatternWide == [c \in {c1, c2} |-> IF c = c1 THEN {m, s} ELSE {s}]
MCCoordPolicy   == [u \in {0, 1, 2} |-> CASE u = 0 -> {sys}
                                          [] u = 1 -> {m}
                                          [] OTHER -> {s}]
==============================================================================
