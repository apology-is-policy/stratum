#!/bin/bash
# Many searches, four at a time; one line each. small.sh PART
cd "$(dirname "$0")"; for n in 2 3 5; do g++ -O2 -std=c++20 -DN=$n -o x$n explore.cc || exit 1; done
export LEVEL=2 OPENSYNC=1 DROP=1 FAST=1 MAX=1500000000 SHOW=0
one() { t0=$SECONDS; o=$(env $1 bash -c 'timeout 3000 ./x$N' 2>&1); rc=$?; [ $rc = 0 ] && echo "$1 ($((SECONDS-t0)) s): $(echo "$o" | tail -1 | sed 's/.*: states/states/')" || echo "$1: rc $rc after $((SECONDS-t0)) s, no verdict"; }
export -f one
list() {
  for rw in 0 1; do for lap in 1 2 4; do
    b="N=3 LAP=$lap BAD=$lap OUT=$lap F=1 A=1 COARSE=1 REWRITE=$rw"
    for st in 777 649 521 897 904 776; do echo "STAGE=$st SAMEHALF=2 $b"; done
    echo "STAGE=905 SAMEHALF=0 $b"; echo "STAGE=777 SAMEHALF=0 $b"
  done; done
  for rw in 0 1; do for lap in 1 2; do
    b="N=2 LAP=$lap BAD=$lap OUT=$lap F=1 A=1 COARSE=0 REWRITE=$rw"
    for st in 905 777 649 521 897 904; do echo "STAGE=$st SAMEHALF=2 $b"; done
    echo "STAGE=905 SAMEHALF=0 $b"; echo "STAGE=777 SAMEHALF=0 $b"
  done; done
}
list | awk -v p="$1" 'NR%4==p' | xargs -P 4 -I{} bash -c 'one "{}"'
