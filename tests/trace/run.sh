#!/bin/bash
# #
#   Trace runner: executes `csf.pl` from a given source tree inside an unprivileged
#   bubblewrap sandbox, with every firewall tool replaced by a fake that records its
#   argv (and stdin for restore-style calls) to a trace file. Nothing real is touched.
#   
#   usage:  run.sh <src-dir> <run-name> <faststart 0|1> <backend none|iptables|nft> [csf args, default -sf]
#   env:    SEEDVAR=<dir>   bind <dir> as /var/lib/csf (to seed csf.4.saved etc. for --initup)
#           FAKE_ACTIVE / FAKE_ENABLED  units the fake systemctl reports as active / enabled, e.g. "nftables"
#           SMTP_TWEAK=1       create /var/cpanel/smtpgidonlytweak (cPanel SMTP Restrictions on)
#           PRE_SH / POST_SH   contents for /etc/csf/csfpre.sh / csfpost.sh
#           CONF_SET="K=V K=V" extra csf.conf overrides (values must not contain spaces)
#           FAKE_MODPROBE=1    replace modprobe with the recording fake (off by default: it adds CMD lines)
#           TRACE_WORK=<dir> scratch dir (default: ${TMPDIR:-/tmp}/csf-trace)
#   output: $TRACE_WORK/run/<run-name>/{tr/trace.txt,stdout.txt,exit.txt,etc/}
#   
#   requires: bwrap, perl
# #
set -u
src=$(cd "$1" && pwd); out=$2; fast=$3; mode=$4; shift 4
args=${*:--sf}
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${TRACE_WORK:-${TMPDIR:-/tmp}/csf-trace}
R=$WORK/run/$out; rm -rf "$R"; mkdir -p "$R/etc" "$R/tr"
FB=/usr/local/csf/fakebin
# fake tools are one script under several names
mkdir -p "$WORK/fakebin"; cp "$HERE/fakebin/fake" "$WORK/fakebin/fake"; cp "$HERE/fakebin/systemctl" "$WORK/fakebin/systemctl"
for n in iptables ip6tables iptables-save ip6tables-save iptables-restore ip6tables-restore ipset nft; do ln -sf fake "$WORK/fakebin/$n"; done

for f in "$src"/csf.* "$src"/*.txt "$src"/*.sh "$src"/*.pl; do [ -f "$f" ] && cp "$f" "$R/etc/"; done
# optional user hooks, e.g. PRE_SH=$'#!/bin/bash\niptables -V\n'
[ -n "${PRE_SH:-}" ]  && printf '%s' "$PRE_SH"  > "$R/etc/csfpre.sh"
[ -n "${POST_SH:-}" ] && printf '%s' "$POST_SH" > "$R/etc/csfpost.sh"
conf=$R/etc/csf.conf
setk() { sed -i "s#^$1 = \".*\"#$1 = \"$2\"#" "$conf"; }
setk TESTING 0; setk FASTSTART "$fast"; setk LF_IPSET 1; setk IPV6 1; setk LFDSTART 0
sed -i "s#^NFT = .*#NFT = \"$FB/nft\"#" "$conf"
setk SYSTEMCTL "$FB/systemctl"
if [ -n "${FAKE_MODPROBE:-}" ]; then ln -sf fake "$WORK/fakebin/modprobe"; setk MODPROBE "$FB/modprobe"; fi
for k in IPTABLES IPTABLES_SAVE IPTABLES_RESTORE IP6TABLES IP6TABLES_SAVE IP6TABLES_RESTORE IPSET; do
  setk $k "$FB/$(echo $k | tr 'A-Z_' 'a-z-')"
done
# extra csf.conf overrides, e.g. CONF_SET="SYNFLOOD=1 UDPFLOOD=1"
for kv in ${CONF_SET:-}; do setk "${kv%%=*}" "${kv#*=}"; done
case $mode in
  none)     sed -i '/^FIREWALL_BACKEND = /d; /^NFT = /d' "$conf" ;;   # a csf.conf from before the option existed
  iptables) setk FIREWALL_BACKEND iptables ;;
  nft)      setk FIREWALL_BACKEND nft ;;
esac
printf '1.2.3.4\ntcp|in|d=22|s=9.9.9.9\n2001:db8::1\n' > "$R/etc/csf.allow"
printf '5.6.7.8\n10.0.0.0/8\n2001:db8::/32\ntcp|in|d=3306|s=6.6.6.6\n' > "$R/etc/csf.deny"

SMTPTWEAK=(); [ -n "${SMTP_TWEAK:-}" ] && SMTPTWEAK=(--dir /var/cpanel --ro-bind /dev/null /var/cpanel/smtpgidonlytweak)   # cPanel "SMTP Restrictions" enabled
if [ -n "${SEEDVAR:-}" ]; then VARARGS="--bind $SEEDVAR /var/lib/csf"; else VARARGS="--dir /var/lib/csf/lock --dir /var/lib/csf/stats"; fi
opt=(); for p in /etc/ssl /etc/resolv.conf; do [ -e $p ] && opt+=(--ro-bind $p $p); done
# shellcheck disable=SC2086
bwrap --ro-bind / / --dev-bind /dev /dev --proc /proc \
  --unshare-user --uid 0 --gid 0 --unshare-net \
  --tmpfs /etc --ro-bind /etc/alternatives /etc/alternatives --ro-bind /etc/passwd /etc/passwd --ro-bind /etc/group /etc/group \
  --ro-bind /etc/ld.so.cache /etc/ld.so.cache "${opt[@]}" \
  --dir /etc/cron.d --dir /etc/sysconfig --bind "$R/etc" /etc/csf \
  --tmpfs /var --dir /var/lib/csf --dir /var/log $VARARGS "${SMTPTWEAK[@]}" \
  --tmpfs /usr/local --dir /usr/local/csf/bin \
  --ro-bind "$src" /usr/local/csf/lib --ro-bind "$WORK/fakebin" $FB --bind "$R/tr" /usr/local/csf/out \
  --setenv TRACE /usr/local/csf/out/trace.txt \
  perl /usr/local/csf/lib/csf.pl $args > "$R/stdout.txt" 2>&1
echo "exit=$?" > "$R/exit.txt"
