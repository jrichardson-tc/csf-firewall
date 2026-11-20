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

echo "nftables backend (FIREWALL_BACKEND=nft)"
payload() { awk '/^STDIN-BEGIN nft/{f=1;next}/^STDIN-END/{f=0}f' "$1"; }
golden() { # <label> <actual-file> <golden-file>
  if [ -n "${UPDATE_GOLDEN:-}" ]; then cp "$2" "$3"; ok "$1 (golden UPDATED)"; return; fi
  if cmp -s "$2" "$3"; then ok "$1 matches golden ($(wc -l < "$3") lines)"; else bad "$1 differs from $3:"; diff "$3" "$2" | head -12; fi
}
GOLD=$HERE/golden
for f in 0 1; do "$HERE/run.sh" "$new" nft_f$f $f nft; done
t0=$WORK/run/nft_f0/tr/trace.txt; t1=$WORK/run/nft_f1/tr/trace.txt
for f in 0 1; do
  t=$WORK/run/nft_f$f/tr/trace.txt
  if [ "$(cat "$WORK/run/nft_f$f/exit.txt")" = "exit=0" ] && [ "$(grep -c '^CMD nft \[-f\] \[-\]$' "$t")" = 1 ] && [ "$(grep -c '^CMD ' "$t")" = 1 ] \
     && [ ! -e "$WORK/run/nft_f$f/etc/csf.error" ]; then ok "-sf FASTSTART=$f: exit 0, ONE atomic 'nft -f -', no iptables/ipset tool touched"
  else bad "-sf FASTSTART=$f: expected exactly one nft -f - and nothing else"; cat "$WORK/run/nft_f$f/exit.txt"; grep '^CMD' "$t" | head -5; fi
done
payload "$t0" > "$WORK/nft_start_f0.nft"; payload "$t1" > "$WORK/nft_start_f1.nft"
if cmp -s "$WORK/nft_start_f0.nft" "$WORK/nft_start_f1.nft"; then ok "FASTSTART 0 and 1 render the same ruleset"; else bad "FASTSTART changes the nft ruleset"; diff "$WORK/nft_start_f0.nft" "$WORK/nft_start_f1.nft" | head -6; fi
golden "default ruleset" "$WORK/nft_start_f0.nft" "$GOLD/nft_start.nft"
if command -v nft >/dev/null 2>&1; then
  out=$(nft -c -f "$GOLD/nft_start.nft" 2>&1 | grep -v 'cache initialization failed\|Operation not permitted' | grep -i error | head -3)
  if [ -z "$out" ]; then ok "default ruleset parses with the real nft grammar checker"; else bad "nft rejected the ruleset:"; echo "$out"; fi
fi

"$HERE/run.sh" "$new" nft_stop 1 nft -f
if [ "$(grep -c '^CMD nft \[-f\] \[-\]$' "$WORK/run/nft_stop/tr/trace.txt")" = 2 ] && [ "$(grep -c '^CMD ' "$WORK/run/nft_stop/tr/trace.txt")" = 2 ] \
   && payload "$WORK/run/nft_stop/tr/trace.txt" | grep -q '^add table ip csf$' && payload "$WORK/run/nft_stop/tr/trace.txt" | grep -q '^delete table ip6 csf$'; then
  ok "csf -f (stop): removes only csf's ip and ip6 tables"
else bad "csf -f did not behave"; cat "$WORK/run/nft_stop/tr/trace.txt"; fi

"$HERE/run.sh" "$new" nft_down 1 nft --initdown
if [ "$(grep -c '^CMD ' "$WORK/run/nft_down/tr/trace.txt")" = 2 ] && grep -q '^CMD nft \[list\] \[table\] \[ip\] \[csf\]$' "$WORK/run/nft_down/tr/trace.txt" \
   && grep -q '^CMD nft \[list\] \[table\] \[ip6\] \[csf\]$' "$WORK/run/nft_down/tr/trace.txt"; then ok "--initdown saves 'nft list table' for ip and ip6"
else bad "--initdown (nft)"; cat "$WORK/run/nft_down/tr/trace.txt"; fi

nseed=$WORK/seed_nft; rm -rf "$nseed"; mkdir -p "$nseed/lock" "$nseed/stats"
printf 'table ip csf {\n\tchain INPUT {\n\t}\n}\n' > "$nseed/csf.4.saved"; printf 'table ip6 csf {\n\tchain INPUT {\n\t}\n}\n' > "$nseed/csf.6.saved"
SEEDVAR=$nseed "$HERE/run.sh" "$new" nft_up 1 nft --initup
if [ "$(grep -c '^CMD nft \[-f\] \[-\]$' "$WORK/run/nft_up/tr/trace.txt")" = 2 ] && grep -q '^delete table ip csf$' "$WORK/run/nft_up/tr/trace.txt" \
   && grep -q '^table ip6 csf {$' "$WORK/run/nft_up/tr/trace.txt" && [ ! -e "$nseed/csf.4.saved" ]; then ok "--initup restores both tables atomically and consumes the saved files"
else bad "--initup (nft)"; cat "$WORK/run/nft_up/tr/trace.txt"; fi

FAKE_ERR=1 "$HERE/run.sh" "$new" nft_fail 0 nft
if [ "$(cat "$WORK/run/nft_fail/exit.txt")" = "exit=1" ] && [ -e "$WORK/run/nft_fail/etc/csf.error" ] && [ "$(grep -c '^CMD nft \[-f\] \[-\]$' "$WORK/run/nft_fail/tr/trace.txt")" = 3 ]; then
  ok "failed load: fail-open (commit, then teardown of ip and ip6) and csf.error written"
else bad "failed-load handling (nft)"; cat "$WORK/run/nft_fail/exit.txt"; grep -c '^CMD' "$WORK/run/nft_fail/tr/trace.txt"; fi

for q in "5.6.7.8:ip saddr 5.6.7.8" "10.1.2.3:ip saddr 10.0.0.0/8" ; do
  ip=${q%%:*}; want=${q#*:}
  "$HERE/run.sh" "$new" nft_grep 0 nft -g "$ip"
  got=$(sed 's/\x1b\[[0-9;]*m//g' "$WORK/run/nft_grep/stdout.txt" | grep -c "DENYIN .*$want")
  only=$(sed 's/\x1b\[[0-9;]*m//g' "$WORK/run/nft_grep/stdout.txt" | grep -c '^ip ')
  if [ "$got" = 1 ] && [ "$only" = 1 ]; then ok "csf -g $ip finds exactly the rule '$want' (and not 15.6.7.80)"; else bad "csf -g $ip (nft): got=$got lines=$only"; fi
done
"$HERE/run.sh" "$new" nft_grep 0 nft -g 9.9.9.9
if sed 's/\x1b\[[0-9;]*m//g' "$WORK/run/nft_grep/stdout.txt" | grep -q 'No matches found for 9.9.9.9 in nftables'; then ok "csf -g with no match says so"; else bad "csf -g no-match message"; fi

# sets: -g reports which set holds the address, with the setting that fills it
"$HERE/run.sh" "$new" nft_grep 0 nft -g 10.1.2.3
if sed 's/\x1b\[[0-9;]*m//g' "$WORK/run/nft_grep/stdout.txt" | grep -q '^IPSET: Set:chain_DENY Match:10.1.2.3 Setting: File:/etc/csf/csf.deny$'; then ok "csf -g finds the address in the set and names csf.deny"; else bad "csf -g set match"; sed 's/\x1b\[[0-9;]*m//g' "$WORK/run/nft_grep/stdout.txt" | grep -n IPSET; fi
"$HERE/run.sh" "$new" nft_grep 0 nft -g 9.9.9.9
if sed 's/\x1b\[[0-9;]*m//g' "$WORK/run/nft_grep/stdout.txt" | grep -q '^IPSET: No matches found for 9.9.9.9$'; then ok "csf -g reports no set match"; else bad "csf -g no set match"; fi

echo "nftables backend: feature matrix (each must load as ONE transaction and parse)"
matrix() { # <name> <CONF_SET...>
  local name=$1; shift
  CONF_SET="$*" "$HERE/run.sh" "$new" "nftm_$name" 0 nft
  local r=$WORK/run/nftm_$name calls perr nerr
  payload "$r/tr/trace.txt" > "$r/rs.nft"
  calls=$(grep -c '^CMD nft \[-f\] \[-\]$' "$r/tr/trace.txt")
  nerr=$(sed 's/\x1b\[[0-9;]*m//g' "$r/stdout.txt" | grep -c '\*ERROR\*\|nft:')
  perr=0; if command -v nft >/dev/null 2>&1; then perr=$(nft -c -f "$r/rs.nft" 2>&1 | grep -v 'cache initialization failed\|Operation not permitted' | grep -ci error); fi
  if [ "$(cat "$r/exit.txt")" = "exit=0" ] && [ "$calls" = 1 ] && [ "$nerr" = 0 ] && [ "$perr" = 0 ]; then ok "$name ($(wc -l < "$r/rs.nft") lines)"
  else bad "$name: $(cat "$r/exit.txt") nft_calls=$calls translation_errors=$nerr parse_errors=$perr"; fi
}
matrix flood      SYNFLOOD=1 UDPFLOOD=1
matrix smtp       SMTP_BLOCK=1 SMTP_REDIRECT=1
matrix strict     DNS_STRICT=1 DNS_STRICT_NS=1 IPV6_ICMP_STRICT=1 ICMP_TIMESTAMPDROP=1 DROP_ONLYRES=1 DROP_IP_LOGGING=1 DROP_PF_LOGGING=1
matrix nospi      LF_SPI=0 IPV6_SPI=0 USE_CONNTRACK=0
matrix docker     DOCKER=1
matrix messenger  MESSENGER=1 MESSENGER_HTTPS_IN=8888
matrix noipset    LF_IPSET=0
# the messenger run must have created its sets and referenced them
if grep -q '^	set MESSENGER {$' "$WORK/run/nftm_messenger/rs.nft" && grep -q '@MESSENGER ' "$WORK/run/nftm_messenger/rs.nft"; then ok "messenger: sets declared and referenced in the same transaction"; else bad "messenger sets missing"; fi
# without LF_IPSET there are no sets at all
if ! grep -q '^	set ' "$WORK/run/nftm_noipset/rs.nft"; then ok "LF_IPSET=0: no sets, per-address rules (as before)"; else bad "LF_IPSET=0 still declared sets"; fi
matrix connlimit  'CONNLIMIT=22;5,80;50' CONNLIMIT_LOGGING=1 IPV6=1
# connlimit: one counter set per rule and family, declared before use, with the log + reset chain
cl=$WORK/run/nftm_connlimit
n4=$(awk '/^table ip csf \{/{f=1} /^table ip6 csf \{/{f=0} f && /^\tset connlimit_/' "$cl/rs.nft" | wc -l)
n6=$(awk '/^table ip6 csf \{/{f=1} f && /^\tset connlimit_/' "$cl/rs.nft" | wc -l)
u=$(grep -c 'add @connlimit_[0-9a-f]* { ip6\? saddr ct count over' "$cl/rs.nft")
if [ "$n4" = 2 ] && [ "$n6" = 2 ] && [ "$u" = 4 ]; then ok "CONNLIMIT: 2 ports x 2 families = 4 counter sets, 4 rules using them"; else bad "CONNLIMIT sets: v4=$n4 v6=$n6 uses=$u"; fi
if grep -q 'ip saddr ct count over 5 }' "$cl/rs.nft" && grep -q 'ip6 saddr ct count over 50 }' "$cl/rs.nft"; then ok "CONNLIMIT: limits and per-family keys carried over (5 / 50, ip saddr / ip6 saddr)"; else bad "CONNLIMIT limits/keys"; fi
if grep -q 'log prefix "Firewall: \*ConnLimit\* "' "$cl/rs.nft" && grep -q 'counter reject with tcp reset' "$cl/rs.nft"; then ok "CONNLIMIT: CONNLIMIT chain logs and resets"; else bad "CONNLIMIT chain contents"; fi
if ! sed 's/\x1b\[[0-9;]*m//g' "$cl/stdout.txt" | grep -qi 'CONNLIMIT is not supported'; then ok "CONNLIMIT: no longer switched off with a warning"; else bad "CONNLIMIT still disabled"; fi
matrix unsupported 'PORTFLOOD=22;tcp;5;300' 'USE_FTPHELPER=21' 'DROP=TARPIT'

echo "lfd.pl nft path (iptablescmd / syscommand / faststart)"
bash "$HERE/lfd-compare.sh" --nft "$new" "$GOLD" || fail=1

echo "lfd.pl ipset* / faststart subs, iptables backend  (baseline vs new)"
bash "$HERE/lfd-compare.sh" "$base" "$new" || fail=1

echo; [ $fail = 0 ] && echo "ALL EQUIVALENT" || echo "DIFFERENCES FOUND"
exit $fail
