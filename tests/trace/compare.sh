#!/bin/bash
# #
#   Behaviour-equivalence check for the firewall backend refactor.
#   
#   Runs csf.pl from a BASELINE tree and a NEW tree through tests/trace/run.sh and
#   requires the recorded tool invocations (argv + stdin payloads) to be identical.
#   Then runs the lfd.pl sub-level comparison (ipset* / faststart).
#   
#   usage:  compare.sh <baseline-src-dir> [<new-src-dir>]        (new defaults to ./src)
#   exit:   0 = all identical, 1 = difference or failure
#   
#   Baseline tip: `git worktree add /tmp/csf-base <commit>` and pass /tmp/csf-base/src.
# #
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
base=$(cd "$1" && pwd); new=$(cd "${2:-$HERE/../../src}" && pwd)
WORK=${TRACE_WORK:-${TMPDIR:-/tmp}/csf-trace}; export TRACE_WORK=$WORK
fail=0
ok()  { echo "  PASS  $*"; }
bad() { echo "  FAIL  $*"; fail=1; }
same() { # <label> <runA> <runB>
  if [ ! -f "$WORK/run/$2/tr/trace.txt" ]; then bad "$1: baseline produced no trace ($(cat "$WORK/run/$2/exit.txt" 2>/dev/null))"; return; fi
  if cmp -s "$WORK/run/$2/tr/trace.txt" "$WORK/run/$3/tr/trace.txt"; then
    ok "$1 ($(wc -l < "$WORK/run/$3/tr/trace.txt") trace lines, $(grep -c STDIN-BEGIN "$WORK/run/$3/tr/trace.txt") stdin payloads)"
  else bad "$1 differs:"; diff "$WORK/run/$2/tr/trace.txt" "$WORK/run/$3/tr/trace.txt" | head -10; fi
}

echo "csf.pl -sf  (baseline vs new)"
for f in 0 1; do
  "$HERE/run.sh" "$base" base_f$f $f none
  "$HERE/run.sh" "$new"  new_none_f$f $f none
  "$HERE/run.sh" "$new"  new_ipt_f$f $f iptables
  same "FASTSTART=$f, FIREWALL_BACKEND absent (upgraded install)" base_f$f new_none_f$f
  same "FASTSTART=$f, FIREWALL_BACKEND=iptables" base_f$f new_ipt_f$f
done

echo "csf.pl --initdown / --initup  (save / restore across reboot)"
"$HERE/run.sh" "$base" base_down 1 none --initdown
"$HERE/run.sh" "$new"  new_down  1 iptables --initdown
same "--initdown" base_down new_down
seed=$WORK/seed; rm -rf "$seed"; mkdir -p "$seed/lock" "$seed/stats"
printf '*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -s 1.1.1.1 -j DROP\nCOMMIT\n' > "$seed/csf.4.saved"
printf '*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n' > "$seed/csf.6.saved"
printf 'create chain_DENY hash:net family inet\nadd chain_DENY 5.6.7.8\n' > "$seed/csf.4.ipsets"
for v in base new; do rm -rf "$WORK/seed_$v"; cp -r "$seed" "$WORK/seed_$v"; done
SEEDVAR=$WORK/seed_base "$HERE/run.sh" "$base" base_up 1 none --initup
SEEDVAR=$WORK/seed_new  "$HERE/run.sh" "$new"  new_up  1 iptables --initup
same "--initup" base_up new_up

echo "FIREWALL_BACKEND=nft must refuse without touching anything"
"$HERE/run.sh" "$new" new_nft 1 nft
if [ "$(cat "$WORK/run/new_nft/exit.txt")" = "exit=1" ] && [ ! -s "$WORK/run/new_nft/tr/trace.txt" ] && [ ! -e "$WORK/run/new_nft/etc/csf.error" ] \
   && grep -q 'under development' "$WORK/run/new_nft/stdout.txt"; then ok "exit 1, clear message, 0 tool calls, no csf.error"
else bad "nft refusal misbehaved"; cat "$WORK/run/new_nft/exit.txt"; fi

echo "lfd.pl ipset* / faststart subs  (baseline vs new)"
bash "$HERE/lfd-compare.sh" "$base" "$new" || fail=1

echo; [ $fail = 0 ] && echo "ALL EQUIVALENT" || echo "DIFFERENCES FOUND"
exit $fail
