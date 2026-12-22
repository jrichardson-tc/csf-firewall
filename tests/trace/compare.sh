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

# kernel modules: the FTP helper needs nf_conntrack_ftp, and FTP behind a DNAT needs nf_nat_ftp as well, which the
# kernel does not load by itself (tests/kernel/nft-netns-behavior.pl shows what happens without it)
FAKE_MODPROBE=1 CONF_SET="USE_FTPHELPER=21" "$HERE/run.sh" "$new" nft_mod 0 nft
FAKE_MODPROBE=1 CONF_SET="USE_FTPHELPER=0" "$HERE/run.sh" "$new" nft_mod0 0 nft
if grep -q '^CMD modprobe \[nf_conntrack_ftp\]$' "$WORK/run/nft_mod/tr/trace.txt" && grep -q '^CMD modprobe \[nf_nat_ftp\]$' "$WORK/run/nft_mod/tr/trace.txt" \
   && ! grep -q '^CMD modprobe' "$WORK/run/nft_mod0/tr/trace.txt"; then
  ok "USE_FTPHELPER loads nf_conntrack_ftp and nf_nat_ftp (and nothing is loaded with USE_FTPHELPER=0)"
else bad "kernel modules for the FTP helper (nft)"; grep '^CMD modprobe' "$WORK/run/nft_mod/tr/trace.txt"; grep -c '^CMD modprobe' "$WORK/run/nft_mod0/tr/trace.txt"; fi

# --initdown with no table to save must not leave an (empty) saved file; --initup with an empty or refused saved file must
# start csf in full instead of "restoring" nothing (a server left with no firewall, exit 0)
dseed=$WORK/seed_down; rm -rf "$dseed"; mkdir -p "$dseed/lock" "$dseed/stats"; printf 'stale\n' > "$dseed/csf.4.saved"; printf 'stale\n' > "$dseed/csf.6.saved"
FAKE_NFT_NOTABLE=1 SEEDVAR=$dseed "$HERE/run.sh" "$new" nft_down_none 1 nft --initdown
if [ ! -e "$dseed/csf.4.saved" ] && [ ! -e "$dseed/csf.6.saved" ]; then ok "--initdown with csf's table already gone leaves no saved file (and removes a stale one)"
else bad "--initdown with no table wrote or kept a saved file"; ls -l "$dseed"; fi
SEEDVAR=$WORK/seed_nft_ok "$HERE/run.sh" "$new" nft_down_ok 1 nft --initdown 2>/dev/null
eseed=$WORK/seed_empty; rm -rf "$eseed"; mkdir -p "$eseed/lock" "$eseed/stats"; : > "$eseed/csf.4.saved"; : > "$eseed/csf.6.saved"
SEEDVAR=$eseed "$HERE/run.sh" "$new" nft_up_empty 1 nft --initup
tu=$WORK/run/nft_up_empty/tr/trace.txt
if [ "$(cat "$WORK/run/nft_up_empty/exit.txt")" = "exit=0" ] && grep -q 'unusable, starting csf' "$WORK/run/nft_up_empty/stdout.txt" && grep -q '^insert rule ip csf INPUT\|chain LOCALINPUT' "$tu"; then
  ok "--initup with an empty saved file starts csf in full instead of loading nothing"
else bad "--initup with an empty saved file"; cat "$WORK/run/nft_up_empty/stdout.txt" | head -5; grep -c '^CMD' "$tu"; fi
rseed=$WORK/seed_refused; rm -rf "$rseed"; mkdir -p "$rseed/lock" "$rseed/stats"; printf 'table ip csf {\n}\n' > "$rseed/csf.4.saved"; printf 'table ip6 csf {\n}\n' > "$rseed/csf.6.saved"
FAKE_ERR=1 SEEDVAR=$rseed "$HERE/run.sh" "$new" nft_up_refused 1 nft --initup
if grep -q 'unusable: ' "$WORK/run/nft_up_refused/stdout.txt"; then ok "--initup: a saved ruleset that nft refuses is reported and csf is started in full"
else bad "--initup with a refused saved ruleset"; head -5 "$WORK/run/nft_up_refused/stdout.txt"; fi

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

# csf --trace: the rule goes into the raw chain, and the user is told where nft traces appear
"$HERE/run.sh" "$new" nft_trace 0 nft --trace add 192.0.2.5
if grep -q '^insert rule ip csf RAW_PREROUTING tcp flags .* ip saddr 192.0.2.5 counter meta nftrace set 1 comment' "$WORK/run/nft_trace/tr/trace.txt" \
   && sed 's/\x1b\[[0-9;]*m//g' "$WORK/run/nft_trace/stdout.txt" | grep -q 'nft monitor trace'; then ok "csf --trace add: nftrace rule in the raw chain, and the output points to 'nft monitor trace'"
else bad "csf --trace add (nft)"; cat "$WORK/run/nft_trace/stdout.txt"; fi
"$HERE/run.sh" "$new" ipt_trace 0 iptables --trace add 192.0.2.5
if grep -q 'TRACE' "$WORK/run/ipt_trace/tr/trace.txt" && ! grep -q 'nft monitor' "$WORK/run/ipt_trace/stdout.txt"; then ok "csf --trace add on the iptables backend is unchanged (no nft hint)"; else bad "csf --trace add (iptables)"; fi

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
matrix portflood  'PORTFLOOD=22;tcp;5;300,80;tcp;20;10' IPV6=1
pf=$WORK/run/nftm_portflood
nb=$(grep -c 'update @rhits_[0-9]* { ip6\? saddr limit rate over' "$pf/rs.nft")
if [ "$nb" = 4 ] && grep -q 'ip saddr limit rate over 60/hour burst 4 packets } counter jump PORTFLOOD' "$pf/rs.nft" && grep -q 'ip6 saddr limit rate over 120/minute burst 19 packets } counter jump PORTFLOOD' "$pf/rs.nft"; then ok "PORTFLOOD: 2 ports x 2 families = 4 buckets, refreshed with update (5/300s = 60/hour burst 4, 20/10s = 120/minute burst 19)"; else bad "PORTFLOOD buckets ($nb)"; fi
matrix portknock  'PORTKNOCKING=22;TCP;20;7000;8000;9000' PORTKNOCKING_LOG=1
pk=$WORK/run/nftm_portknock
nl=$(grep -c '^	set recent_PK_22_S[123] {' "$pk/rs.nft")
if [ "$nl" = 3 ] && [ "$(grep -c 'timeout 20s' "$pk/rs.nft")" = 3 ] && grep -q 'ip saddr @recent_PK_22_S3 counter accept' "$pk/rs.nft" && grep -q 'delete @recent_PK_22_S1 { ip saddr }' "$pk/rs.nft"; then ok "PORTKNOCKING: 3 timed lists, final accept, remove-on-advance"; else bad "PORTKNOCKING lists ($nl)"; fi
matrix ftphelper  USE_FTPHELPER=21 IPV6=1
fh=$WORK/run/nftm_ftphelper
if [ "$(grep -c '^	ct helper csf_ftp {' "$fh/rs.nft")" = 2 ] && grep -q 'ct helper set "csf_ftp"' "$fh/rs.nft" && grep -q 'ct state related ct helper "ftp"' "$fh/rs.nft"; then ok "USE_FTPHELPER: helper object per family, assigned in the raw chains, related traffic accepted"; else bad "USE_FTPHELPER"; fi
# Config warnings are only printed by -s/-r/-ra (not by the -sf the matrix uses), so a check that a warning is
# ABSENT must run in that mode, and must prove it can see a warning at all (TARPIT is the control).
warnrun() { local name=$1; shift; CONF_SET="$*" "$HERE/run.sh" "$new" "nftw_$name" 0 nft -s; sed 's/\x1b\[[0-9;]*m//g' "$WORK/run/nftw_$name/stdout.txt"; }
if warnrun tarpit 'DROP=TARPIT' | grep -q 'TARPIT.*no nftables equivalent'; then ok "warnings are visible in this mode (control: TARPIT falls back to DROP with a warning)"
else bad "control failed: the TARPIT warning is not visible, so the checks below prove nothing"; fi
all=$(warnrun features 'CONNLIMIT=22;5' 'PORTFLOOD=22;tcp;5;300' 'PORTKNOCKING=22;TCP;20;7000;8000;9000' 'USE_FTPHELPER=21')
if ! printf '%s\n' "$all" | grep -qiE 'is not supported by the nftables backend|\) - disabled'; then ok "CONNLIMIT, PORTFLOOD, PORTKNOCKING and USE_FTPHELPER are no longer switched off"; else bad "a feature is still disabled:"; printf '%s\n' "$all" | grep -iE 'not supported|disabled'; fi
if [ "$(cat "$WORK/run/nftw_features/exit.txt")" = "exit=0" ]; then ok "all four together start cleanly"; else bad "all four together: $(cat "$WORK/run/nftw_features/exit.txt")"; fi

# Phase 5: user-facing text and the hook warning
hookrun() { local name=$1 mode=$2; PRE_SH=$'#!/bin/bash\n# iptables in a comment is fine\niptables -V\n' POST_SH=$'#!/bin/bash\nipset list\n/sbin/ip6tables -L\n' "$HERE/run.sh" "$new" "p5_$name" 0 "$mode" -s; sed 's/\x1b\[[0-9;]*m//g' "$WORK/run/p5_$name/stdout.txt"; }
hn=$(hookrun hook_nft nft); hi=$(hookrun hook_ipt iptables)
if printf '%s\n' "$hn" | grep -q 'csfpre.sh runs iptables/ip6tables/ipset on line 3\.'; then ok "nft: csfpre line with iptables is reported (the comment line is not)"; else bad "nft: csfpre warning missing/wrong:"; printf '%s\n' "$hn" | grep -i 'runs iptables'; fi
if printf '%s\n' "$hn" | grep -q 'csfpost.sh runs iptables/ip6tables/ipset on lines 2,3\.'; then ok "nft: csfpost lines 2 and 3 (ipset, absolute-path ip6tables) are reported"; else bad "nft: csfpost warning missing/wrong:"; printf '%s\n' "$hn" | grep -i 'runs iptables'; fi
if ! printf '%s\n' "$hi" | grep -q 'runs iptables/ip6tables/ipset'; then ok "iptables backend: no hook warning"; else bad "iptables backend printed the nft hook warning"; fi
if ! printf '%s\n' "$all" | grep -q 'runs iptables/ip6tables/ipset'; then ok "nft: the shipped (comment-only) csfpre/csfpost raise no warning"; else bad "shipped hooks trigger the warning"; fi
"$HERE/run.sh" "$new" p5_l_nft 0 nft -l;  "$HERE/run.sh" "$new" p5_l6_nft 0 nft -l6; "$HERE/run.sh" "$new" p5_l_ipt 0 iptables -l
if grep -q '^nftables table ip csf' "$WORK/run/p5_l_nft/stdout.txt" && ! grep -qE '^ip6?tables [a-z]+ table$' "$WORK/run/p5_l_nft/stdout.txt"; then ok "csf -l on nft: one nftables heading, no iptables table headings"; else bad "csf -l on nft headings"; head -5 "$WORK/run/p5_l_nft/stdout.txt"; fi
if grep -q '^nftables table ip6 csf' "$WORK/run/p5_l6_nft/stdout.txt"; then ok "csf -l6 on nft: ip6 csf heading"; else bad "csf -l6 on nft heading"; fi
if grep -q '^iptables filter table' "$WORK/run/p5_l_ipt/stdout.txt"; then ok "csf -l on iptables: unchanged heading"; else bad "csf -l on iptables heading changed"; fi

# Phase 6: a host that runs nft does not need the iptables family installed; one that runs iptables still does
NOIPT="IPTABLES=/nonexistent/iptables IP6TABLES=/nonexistent/ip6tables IPTABLES_SAVE=/nonexistent/s IPTABLES_RESTORE=/nonexistent/r IP6TABLES_SAVE=/nonexistent/s6 IP6TABLES_RESTORE=/nonexistent/r6 IPSET=/nonexistent/ipset"
"$HERE/run.sh" "$new" p6_ref 0 nft -sf
CONF_SET="$NOIPT" "$HERE/run.sh" "$new" p6_noipt_nft 0 nft -sf
CONF_SET="$NOIPT" "$HERE/run.sh" "$new" p6_noipt_ipt 0 iptables -sf
if [ "$(cat "$WORK/run/p6_noipt_nft/exit.txt")" = "exit=0" ] && cmp -s "$WORK/run/p6_ref/tr/trace.txt" "$WORK/run/p6_noipt_nft/tr/trace.txt"; then ok "nft: no iptables/ip6tables/ipset binaries installed, same ruleset loaded"; else bad "nft without iptables binaries: $(cat "$WORK/run/p6_noipt_nft/exit.txt")"; head -3 "$WORK/run/p6_noipt_nft/stdout.txt"; fi
if [ "$(cat "$WORK/run/p6_noipt_ipt/exit.txt")" != "exit=0" ] && grep -q 'path to iptables is either not set or incorrect' "$WORK/run/p6_noipt_ipt/stdout.txt"; then ok "iptables backend: missing iptables binary is still a hard error (control)"; else bad "control failed: the iptables backend started without iptables"; fi
CONF_SET="NFT=/nonexistent/nft" "$HERE/run.sh" "$new" p6_nonft 0 nft -sf
if grep -q 'path to nft is either not set or incorrect' "$WORK/run/p6_nonft/stdout.txt" 2>/dev/null; then ok "nft backend: missing nft binary is reported"; else bad "missing nft binary not reported"; head -3 "$WORK/run/p6_nonft/stdout.txt"; fi

# Phase 6: cPanel "SMTP Restrictions" (cpanel_smtp_restrict) only clashes with a firewall that flushes every table
SMTP_TWEAK=1 "$HERE/run.sh" "$new" p6_smtp_ipt 0 iptables -s; SMTP_TWEAK=1 "$HERE/run.sh" "$new" p6_smtp_nft 0 nft -s
if sed 's/\x1b\[[0-9;]*m//g' "$WORK/run/p6_smtp_ipt/stdout.txt" | grep -q 'incompatible with this firewall'; then ok "iptables backend: cPanel SMTP Restrictions still reported as incompatible (control)"; else bad "control failed: no SMTP Restrictions warning on the iptables backend"; fi
if ! sed 's/\x1b\[[0-9;]*m//g' "$WORK/run/p6_smtp_nft/stdout.txt" | grep -q 'incompatible with this firewall'; then ok "nft backend: no SMTP Restrictions incompatibility warning"; else bad "nft backend still warns that SMTP Restrictions are incompatible"; fi

# Phase 6: nftables.service (its stop/reload run `nft flush ruleset`)
svc() { local name=$1 mode=$2; shift 2; env "$@" "$HERE/run.sh" "$new" "p6_svc_$name" 0 "$mode" -s; sed 's/\x1b\[[0-9;]*m//g' "$WORK/run/p6_svc_$name/stdout.txt"; }
if svc nft_en nft FAKE_ENABLED=nftables | grep -q 'nftables.service is enabled.*flush ruleset'; then ok "nft: enabled nftables.service is reported"; else bad "nft: enabled nftables.service not reported"; fi
if svc nft_act nft FAKE_ACTIVE=nftables | grep -q 'nftables.service is active'; then ok "nft: active (not enabled) nftables.service is reported"; else bad "nft: active nftables.service not reported"; fi
if ! svc nft_off nft FAKE_ENABLED=other | grep -q 'nftables.service'; then ok "nft: no warning when nftables.service is neither enabled nor active"; else bad "nft: spurious nftables.service warning"; fi
if ! svc ipt_en iptables FAKE_ENABLED=nftables FAKE_ACTIVE=nftables | grep -q 'nftables.service'; then ok "iptables backend: nftables.service is not mentioned"; else bad "iptables backend printed the nftables.service warning"; fi

# Phase 6: csf --switch-flush removes the rules of the backend that is NOT configured (gap-free backend switch)
"$HERE/run.sh" "$new" p6_sw_nft 0 nft --switch-flush; "$HERE/run.sh" "$new" p6_f_ipt 0 iptables -f
flushseq() { grep -E '^CMD (iptables|ip6tables|ipset)' "$1" | grep -vE -- '--version| -L |\[-L\]|TESTDENY|-nv'; }
flushseq "$WORK/run/p6_sw_nft/tr/trace.txt" > "$WORK/sw_a.txt"; n=$(wc -l < "$WORK/sw_a.txt")
flushseq "$WORK/run/p6_f_ipt/tr/trace.txt" | tail -n "$n" > "$WORK/sw_b.txt"
if [ "$n" -gt 20 ] && cmp -s "$WORK/sw_a.txt" "$WORK/sw_b.txt"; then ok "nft configured: --switch-flush runs the same $n iptables/ip6tables/ipset flush commands as csf -f on the iptables backend"; else bad "--switch-flush differs from csf -f ($n commands)"; diff "$WORK/sw_a.txt" "$WORK/sw_b.txt" | head -6; fi
FAKE_NFT_EMPTY=1 "$HERE/run.sh" "$new" p6_sw_refuse 0 nft --switch-flush
if [ "$(cat "$WORK/run/p6_sw_refuse/exit.txt")" = "exit=1" ] && grep -q 'rules are not loaded' "$WORK/run/p6_sw_refuse/stdout.txt" && ! grep -qE -- '--flush|--delete-chain' "$WORK/run/p6_sw_refuse/tr/trace.txt"; then ok "nft configured but not loaded: --switch-flush refuses and removes nothing"; else bad "--switch-flush did not refuse (nft not loaded)"; fi
"$HERE/run.sh" "$new" p6_sw_ipt 0 iptables --switch-flush
if grep -q 'nftables rules removed' "$WORK/run/p6_sw_ipt/stdout.txt" && [ "$(grep -c 'STDIN-BEGIN nft' "$WORK/run/p6_sw_ipt/tr/trace.txt")" -ge 1 ] && grep -q 'delete table ip csf' "$WORK/run/p6_sw_ipt/tr/trace.txt" && ! grep -qE -- '--flush|--delete-chain' "$WORK/run/p6_sw_ipt/tr/trace.txt"; then ok "iptables configured: --switch-flush deletes the nft csf tables and flushes no iptables"; else bad "--switch-flush (iptables configured) did the wrong thing"; grep -E 'STDIN|delete' "$WORK/run/p6_sw_ipt/tr/trace.txt" | head -5; fi
FAKE_IPT_EMPTY=1 "$HERE/run.sh" "$new" p6_sw_irefuse 0 iptables --switch-flush
if [ "$(cat "$WORK/run/p6_sw_irefuse/exit.txt")" = "exit=1" ] && ! grep -q 'STDIN-BEGIN nft' "$WORK/run/p6_sw_irefuse/tr/trace.txt"; then ok "iptables configured but not loaded: --switch-flush refuses and removes nothing"; else bad "--switch-flush did not refuse (iptables not loaded)"; fi

# csf -v names the firewall backend and says whether its rules are loaded. The check is one list command, the last one
# issued (on iptables, loading the config already runs iptables --version and the TESTDENY probe, for every command)
vrun() { local name=$1 mode=$2; shift 2; env "$@" "$HERE/run.sh" "$new" "p6_v_$name" 0 "$mode" -v; }
vchk() { # <name> <expected Firewall: line> <expected only command>
    local R=$WORK/run/p6_v_$1 cmds; cmds=$(grep '^CMD' "$R/tr/trace.txt" | sed 's/[][]//g' | tail -n1)
    if grep -qx "$2" "$R/stdout.txt" && [ "$(tail -n1 "$R/stdout.txt")" = "$2" ] && grep -q '^Channel: ' "$R/stdout.txt" && [ "$cmds" = "CMD $3" ]; then ok "csf -v ($1): \"$2\""
    else bad "csf -v ($1): expected \"$2\" as the last line and \"$3\" as the last command"; cat "$R/stdout.txt"; echo "$cmds"; fi; }
vrun nft nft; vchk nft 'Firewall: nftables (rules loaded)' 'nft list chain ip csf LOCALINPUT'
vrun nft_off nft FAKE_NFT_EMPTY=1; vchk nft_off 'Firewall: nftables (rules not loaded)' 'nft list chain ip csf LOCALINPUT'
vrun ipt iptables; vchk ipt 'Firewall: iptables (rules loaded)' 'iptables -L LOCALINPUT -n'
vrun ipt_off iptables FAKE_IPT_EMPTY=1; vchk ipt_off 'Firewall: iptables (rules not loaded)' 'iptables -L LOCALINPUT -n'

# DOCKER=1: with nft, csf's FORWARD chain also accepts DNATed traffic into the Docker devices (Docker's own accept rules
# are in another table and cannot override csf's drop); DOCKER_DEVICE may list devices; the iptables backend is unchanged
CONF_SET="DOCKER=1 DOCKER_DEVICE=docker0,br-+" "$HERE/run.sh" "$new" nft_dk 0 nft
CONF_SET="DOCKER=1 DOCKER_DEVICE=docker0,br-+" "$HERE/run.sh" "$new" ipt_dk 0 iptables
CONF_SET="DOCKER=1" "$HERE/run.sh" "$new" ipt_dk1 0 iptables
CONF_SET="DOCKER=1 DOCKER_DEVICE=docker0;x" "$HERE/run.sh" "$new" nft_dkbad 0 nft -r
nfwd() { sed -n '/^\tchain FORWARD {$/,/^\t}$/p' "$1" | sed -n '1,/^\t}$/p'; }
dkf=$(nfwd "$WORK/run/nft_dk/tr/trace.txt")
if [ "$(grep -c 'ct status dnat' <<< "$dkf")" = 2 ] && grep -q 'oifname "docker0" ct status dnat' <<< "$dkf" && grep -q 'oifname "br-\*" ct status dnat' <<< "$dkf" \
   && grep -q 'iifname "br-\*" oifname != "br-\*" counter accept' <<< "$dkf"; then ok "nft DOCKER=1: FORWARD accepts DNATed traffic and the bridge traffic of every device in DOCKER_DEVICE (docker0,br-+)"
else bad "nft DOCKER=1 FORWARD rules"; echo "$dkf"; fi
if ! grep -q 'DNAT' "$WORK/run/ipt_dk/tr/trace.txt" && [ "$(grep -c '^CMD iptables.*-A\] \[FORWARD\].*\[br-+\]' "$WORK/run/ipt_dk/tr/trace.txt")" = 3 ] \
   && ! grep -q 'DNAT' "$WORK/run/ipt_dk1/tr/trace.txt" && [ "$(grep -c '^CMD iptables.*FORWARD.*docker0' "$WORK/run/ipt_dk1/tr/trace.txt")" = 3 ]; then ok "iptables DOCKER=1: no DNAT rule; one device gives the same three FORWARD rules as before, a list gives them per device"
else bad "iptables DOCKER=1 rules"; grep -E 'DNAT|FORWARD' "$WORK/run/ipt_dk/tr/trace.txt" | head; fi
if grep -q 'invalid device name \[docker0;x\]' "$WORK/run/nft_dkbad/stdout.txt" && ! grep -q 'docker0;x' "$WORK/run/nft_dkbad/tr/trace.txt"; then ok "an invalid DOCKER_DEVICE name is reported and never reaches a rule"
else bad "invalid DOCKER_DEVICE"; grep -i docker "$WORK/run/nft_dkbad/stdout.txt" | head -3; fi

echo "lfd.pl nft path (iptablescmd / syscommand / faststart)"
bash "$HERE/lfd-compare.sh" --nft "$new" "$GOLD" || fail=1

echo "lfd.pl ipset* / faststart subs, iptables backend  (baseline vs new)"
bash "$HERE/lfd-compare.sh" "$base" "$new" || fail=1

echo; [ $fail = 0 ] && echo "ALL EQUIVALENT" || echo "DIFFERENCES FOUND"
exit $fail
