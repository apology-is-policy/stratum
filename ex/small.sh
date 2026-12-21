#!/bin/bash
# Searches, a few at a time; one line each. small.sh PART
cd "$(dirname "$0")"; for n in 2 3 5; do g++ -O2 -std=c++20 -DN=$n -o x$n explore.cc || exit 1; done
export LEVEL=2 OPENSYNC=1 DROP=1 FAST=1 MAX=400000000 SHOW=0
one() { t0=$SECONDS; o=$(env $1 bash -c 'timeout 4000 ./x$N' 2>&1); rc=$?; [ $rc = 0 ] && echo "$1 ($((SECONDS-t0)) s): $(echo "$o" | tail -1 | sed 's/.*: states/states/')" || echo "$1: rc $rc after $((SECONDS-t0)) s, no verdict: $(echo "$o" | tail -1 | cut -c1-80)"; }
export -f one
case $1 in
 uniq) P=1; L() { for l in 4 2 1; do echo "STAGE=905 SAMEHALF=2 N=3 UNIQ=1 LAP=$l BAD=$l OUT=$l F=1 A=1 COARSE=1"; done; echo "STAGE=905 SAMEHALF=2 N=3 UNIQ=1 COARSE=1"; };;
 uniq2) P=2; L() { for l in 1 2; do echo "STAGE=905 SAMEHALF=2 N=2 UNIQ=1 LAP=$l BAD=$l OUT=$l F=1 A=1 COARSE=1 REWRITE=1"; done; echo "STAGE=393 SAMEHALF=2 N=3 UNIQ=1 LAP=4 BAD=4 OUT=4 F=1 A=1 COARSE=1"; };;
 rev) P=2; L() { for l in 1 2 4; do echo "STAGE=9097 SAMEHALF=2 N=3 LAP=$l BAD=$l OUT=$l F=1 A=1 COARSE=1"; done; for l in 1 4; do echo "STAGE=9097 SAMEHALF=2 N=3 LAP=$l BAD=$l OUT=$l F=2 A=1 COARSE=1"; done; };;
 rw*) P=1; L() { l=${1#rw}; for v in "777 2" "649 2" "905 0"; do set -- $v; echo "STAGE=$1 SAMEHALF=$2 N=3 LAP=$l BAD=$l OUT=$l F=1 A=1 COARSE=1 REWRITE=1"; done; };;
esac
L "$1" | xargs -P $P -I{} bash -c 'one "{}"'
