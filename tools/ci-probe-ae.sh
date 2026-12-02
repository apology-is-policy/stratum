#!/bin/bash
# Probe (not for main): per-test timings of the slow binaries, isolated and in process.
cd build/tests || exit 2
now() { python3 -c 'import time; print("%.2f" % time.time())'; }
for t in test_fs_windows test_fs_phase8 test_corvus_mount test_btree_engine test_fs_snapshot_capacity; do
  for nf in 0 1; do
    s=$(now)
    STM_TEST_TIMING=1 STM_TEST_NOFORK=$nf timeout 1200 ./$t > /tmp/$t.$nf.out 2>&1; rc=$?
    e=$(now)
    echo "== $t nofork=$nf rc=$rc wall=$(python3 -c "print('%.1f' % ($e - $s))")"
    awk '/^TIME /{for(i=3;i<=NF;i++){split($i,kv,"=");sum[kv[1]]+=kv[2]}; n++} /^TOTAL /{tot+=$3}
         END{if(n) printf "   tests=%d sum: fork=%.0f before=%.0f body=%.0f left=%.0f total=%.0f exit+rest=%.0f ms\n", n, sum["fork"], sum["before"], sum["body"], sum["left"], tot, tot-sum["fork"]-sum["before"]-sum["body"]-sum["left"]}' /tmp/$t.$nf.out
    grep -E '^(ok|FAIL) ' /tmp/$t.$nf.out | sed -E 's/^(ok|FAIL) +([^ ]+) \(([0-9.]+) ms.*/\3 \1 \2/' | sort -rn | head -6 | sed 's/^/   /'
    grep -E 'bound: waits|FAIL|ERROR|WARNING: ThreadSanitizer' /tmp/$t.$nf.out | head -6 | sed 's/^/   /'
  done
done
exit 0
