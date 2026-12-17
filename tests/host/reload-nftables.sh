#!/bin/bash
# #
#   `systemctl reload nftables` with csf on the nftables backend, with a real systemd and the distribution's real
#   nftables.service, in a podman container of its own (own network namespace: nothing touches the host's rules).
#
#   usage (root, a host with podman and access to the image registry; no csf install needed on the host):
#       tests/host/reload-nftables.sh <csf.tgz> [image]
#   <csf.tgz>  a csf package with the top directory csf/  (tar --transform 's,^src,csf,' -czf csf.tgz src)
#   [image]    default docker.io/almalinux/9-init   (docker.io/almalinux/10-init for AlmaLinux 10)
#
#   The distribution's nftables.service reloads with `nft 'flush ruleset; include ...'`, which removes every table,
#   csf's included. The csf.service of this fork has ReloadPropagatedFrom=nftables.service and ExecReload=csf -r. The
#   test runs the packaged unit and, as a control, the same unit without those two lines (the behaviour before).
#   Output ends with RESULT: n/m passed. The container and the built image are removed on exit; the pulled base
#   image is kept.
# #
set -u
PKG=${1:?usage: $0 <csf.tgz> [image]}
IMAGE=${2:-docker.io/almalinux/9-init}
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 2; }
command -v podman >/dev/null || { echo "podman not found"; exit 2; }
PKG=$(readlink -f "$PKG"); [ -f "$PKG" ] || { echo "$PKG not found"; exit 2; }
tar tzf "$PKG" | grep -q '^csf/csf.service$' || { echo "$PKG has no csf/csf.service"; exit 2; }
TAG=$(echo "$IMAGE" | tr '/:.' '___' | sed 's/^docker_io_//')
IMG=csftest-reload-$TAG; C=csftest-reload-$$
W=$(mktemp -d "${HOME:-/root}/csftest-reload-XXXXXX")
n=0; fail=0
ok()  { n=$((n+1)); echo "PASS  $*"; }
bad() { n=$((n+1)); fail=$((fail+1)); echo "FAIL  $*"; [ -n "${DETAIL:-}" ] && echo "      $DETAIL"; DETAIL=; }
check() { local name=$1; shift; if "$@"; then ok "$name"; else bad "$name"; fi; }
cleanup() { podman rm -f "$C" >/dev/null 2>&1; podman rmi -f "$IMG" >/dev/null 2>&1; rm -rf "$W";
            podman ps -a --format '{{.Names}}' | grep -q "^$C\$" && echo "CLEANUP: container $C left" || echo "CLEANUP: container and image removed"; }
trap cleanup EXIT
X() { podman exec "$C" "$@"; }
S() { podman exec "$C" bash -c "$1"; }       # a shell line inside the container
in_c() { podman exec "$C" bash -c "$1" >/dev/null 2>&1; }
has_csf() { in_c 'nft list table ip csf'; }
has_user() { in_c 'nft list table inet csftest_user'; }
wait_for() { local what=$1 t=${2:-60} i=0; while [ $i -lt $((t*10)) ]; do S "$what" >/dev/null 2>&1 && return 0; sleep 0.1; i=$((i+1)); done; return 1; }

echo "== build ($IMAGE)"
cp "$PKG" "$W/csf.tgz"
cat > "$W/Containerfile" <<EOF
FROM $IMAGE
RUN dnf -y install nftables perl perl-libwww-perl perl-LWP-Protocol-https perl-Time-HiRes perl-Math-BigInt iproute procps-ng tar gzip hostname cronie which findutils && dnf clean all
COPY csf.tgz /usr/src/csf.tgz
EOF
if ! podman build --network=host -q -t "$IMG" "$W" > "$W/build.log" 2>&1; then echo "build failed:"; tail -20 "$W/build.log"; exit 2; fi
echo "built"

echo "== boot: own network namespace, real systemd"
# --network none: the container's only interface is lo, in a namespace of its own, so netavark never touches the host
podman run -d --name "$C" --network none --systemd=always --cap-add NET_ADMIN --cap-add NET_RAW "$IMG" > /dev/null || { echo "cannot start the container"; exit 2; }
wait_for 'systemctl is-system-running 2>/dev/null | grep -qE "running|degraded"' 90 || { echo "systemd did not come up"; podman logs "$C" | tail; exit 2; }
S 'nft --version; systemctl --version | head -1; uname -r' | sed 's/^/      /'
# the installer picks systemd or SysV by looking at PID 1, so it has to run in the booted container, not at build time
podman exec "$C" bash -c 'cd /usr/src && tar xzf csf.tgz && cd csf && CSF_BACKEND=nft sh install.sh' > "$W/install.log" 2>&1
check "the installer put csf.service in /usr/lib/systemd/system and enabled it" in_c 'test -f /usr/lib/systemd/system/csf.service && systemctl is-enabled csf | grep -q enabled'
[ -f "$W/install.log" ] && ! podman exec "$C" test -f /usr/lib/systemd/system/csf.service && tail -5 "$W/install.log" | cut -c1-160
S 'cat > /etc/sysconfig/nftables.conf <<EOT
table inet csftest_user {
	chain input { type filter hook input priority 10; policy accept; }
}
EOT
sed -i "s/^TESTING = .*/TESTING = \"0\"/; s/^LF_DAEMON = .*/LF_DAEMON = \"0\"/; s/^IPV6 = .*/IPV6 = \"1\"/" /etc/csf/csf.conf
systemctl enable --now nftables >/dev/null 2>&1; systemctl daemon-reload'
check "csf.conf selects the nftables backend (CSF_BACKEND=nft install)" in_c 'grep -q "^FIREWALL_BACKEND = \"nft\"" /etc/csf/csf.conf'
check "nftables.service is active and has loaded the user table from /etc/sysconfig/nftables.conf" in_c 'systemctl is-active nftables | grep -q ^active && nft list table inet csftest_user'

# csf up, csf.service active (as it is after a normal boot)
podman exec "$C" bash -c 'csf -r 2>&1; systemctl restart csf 2>&1' > "$W/start.log" 2>&1
check "csf is loaded (table ip csf) and csf.service is active" in_c 'nft list table ip csf && systemctl is-active csf | grep -q ^active' || { sed 's/\x1b\[[0-9;]*m//g' "$W/start.log" | head -25 | cut -c1-200; }

reload_and_poll() {      # reload nftables, then wait for csf's table; prints "<ms until the command returned> <ms until csf's table was back> rc=<n>"
  S 'rm -f /tmp/poll; ( while :; do if nft list table ip csf >/dev/null 2>&1; then echo P; else echo A; fi >> /tmp/poll; sleep 0.05; done ) & echo $! > /tmp/poll.pid
     t0=$(date +%s%N); systemctl reload nftables; rc=$?; t1=$(date +%s%N)
     i=0; until nft list table ip csf >/dev/null 2>&1 || [ $i -ge 600 ]; do sleep 0.05; i=$((i+1)); done; t2=$(date +%s%N)
     sleep 0.3; kill $(cat /tmp/poll.pid); wait 2>/dev/null
     echo "$(( (t1 - t0) / 1000000 ))ms $(( (t2 - t0) / 1000000 ))ms rc=$rc"'
}

echo "== control: the unit as it was before (no ReloadPropagatedFrom, no ExecReload)"
S "grep -v -E '^(ReloadPropagatedFrom=|ExecReload=|# The distribution|# tables|# Reloading it)' /usr/lib/systemd/system/csf.service > /etc/systemd/system/csf.service; systemctl daemon-reload; systemctl restart csf"
check "the control unit has no ExecReload" in_c '! systemctl cat csf | grep -q "^ExecReload="'
check "control: before the reload csf's table is there" has_csf
S 'systemctl reload nftables'
sleep 6
if has_csf; then DETAIL="csf's table survived a reload of nftables.service; the premise of the feature does not hold here"; bad "control: reload nftables removes csf's table (the problem)"; else ok "control: reload nftables removes csf's table and nothing puts it back (6 s later)"; fi
check "control: the user's own table from nftables.conf IS restored by the reload (only csf is lost)" has_user
S 'csf -r >/dev/null 2>&1'
S 'rm -f /etc/systemd/system/csf.service; systemctl daemon-reload; systemctl restart csf'

echo "== the packaged unit"
check "the packaged csf.service has ExecReload and ReloadPropagatedFrom=nftables.service" in_c 'systemctl cat csf | grep -q "^ExecReload=/usr/sbin/csf -r" && systemctl show csf -p ReloadPropagatedFrom | grep -q nftables.service'
check "before: csf loaded, csf.service active" in_c 'nft list table ip csf && systemctl is-active csf | grep -q ^active'
res=$(reload_and_poll); echo "      reload command returned / csf's table back after: $res"
read -r t_cmd t_back rest <<< "$res"
t_back=${t_back%ms}
check "systemctl reload nftables returns success" test "$rest" = rc=0
check "csf's table is back after the reload (the propagated reload runs csf -r; it is queued after nftables)" has_csf
check "the user's own table is there too" has_user
check "csf's table was missing for under 10 s (${t_back} ms)" test "${t_back:-99999}" -lt 10000
check "csf.service is still active and its rules are complete (DENYIN and LOCALINPUT chains)" in_c 'systemctl is-active csf | grep -q ^active && nft list chain ip csf LOCALINPUT && nft list chain ip csf DENYIN'
check "ip6 csf is back as well" in_c 'nft list table ip6 csf'
S 'echo 9.9.9.9 >> /etc/csf/csf.deny; csf -r >/dev/null 2>&1; systemctl reload nftables'
wait_for 'nft list table ip csf >/dev/null 2>&1' 30
check "an entry in csf.deny is enforced again after the reload" in_c 'nft list table ip csf | grep -q 9.9.9.9'
S 'sed -i "/^9.9.9.9/d" /etc/csf/csf.deny; csf -r >/dev/null 2>&1'
S 'for i in 1 2 3; do systemctl reload nftables || exit 1; sleep 3; done'
wait_for 'nft list table ip csf >/dev/null 2>&1' 30
check "three reloads in a row all succeed and leave csf loaded" has_csf

echo "== limits (documented in the user guide)"
S 'systemctl stop csf >/dev/null 2>&1; csf -r >/dev/null 2>&1'
check "setup: csf loaded by hand, csf.service inactive" in_c 'nft list table ip csf && ! systemctl is-active csf | grep -q ^active'
S 'systemctl reload nftables'; sleep 4
if has_csf; then ok "csf.service inactive: the reload is not propagated (csf's table is NOT restored, lfd does it) -- UNEXPECTED, it was restored"; else ok "csf.service inactive: the reload is not propagated, csf's table is gone until lfd or csf -r restores it"; fi
S 'csf -r >/dev/null 2>&1; systemctl restart csf >/dev/null 2>&1'
S 'systemctl stop nftables'; sleep 2
if has_csf; then echo "INFO  systemctl stop nftables: csf's table survived"; else echo "INFO  systemctl stop nftables: csf's table is gone (nft flush ruleset); restore with csf -r"; fi
S 'systemctl start nftables; systemctl restart csf >/dev/null 2>&1'

echo "== stop and start of csf.service (what a reboot does to csf)"
S 'systemctl stop csf >/dev/null 2>&1'
check "stopping csf.service saves the rules (csf.4.saved) and removes the tables" in_c 'test -s /var/lib/csf/csf.4.saved && ! nft list table ip csf'
S 'systemctl start csf >/dev/null 2>&1'
check "starting csf.service restores them" has_csf

# the table is already gone when csf.service is stopped (nft flush ruleset, a crash): the stop must not save an empty
# ruleset that the next start would "restore" as no firewall at all
S 'systemctl stop nftables; sleep 1; systemctl start nftables'
check "setup: nftables.service was stopped and started, csf's table is gone, csf.service still active" in_c '! nft list table ip csf && systemctl is-active csf | grep -q ^active'
S 'systemctl restart csf >/dev/null 2>&1'
check "restarting csf.service with its table already gone still ends with csf loaded (no empty saved ruleset)" has_csf
check "and with ip6 csf" in_c 'nft list table ip6 csf'
check "and csf's rules are complete (LOCALINPUT chain, DENYIN chain)" in_c 'nft list chain ip csf LOCALINPUT && nft list chain ip csf DENYIN'

echo "== boot order"
# a graceful stop, so that systemd runs csf.service's ExecStop (--initdown) as it does at a real shutdown
podman restart -t 120 "$C" >/dev/null 2>&1
wait_for 'systemctl is-system-running 2>/dev/null | grep -qE "running|degraded"' 120
wait_for 'nft list table ip csf >/dev/null 2>&1' 60
if ! has_csf; then podman exec "$C" bash -c 'systemctl status csf --no-pager -l 2>&1 | tail -14; ls -l /var/lib/csf/ | head; journalctl -u csf --no-pager 2>&1 | tail -10' | cut -c1-200; fi
check "after a reboot csf's table is loaded (csf.service started after nftables.service)" has_csf
check "after a reboot the user's own table is loaded" has_user
check "nftables.service entered before csf.service" in_c 'a=$(systemctl show nftables -p ActiveEnterTimestampMonotonic --value); b=$(systemctl show csf -p ActiveEnterTimestampMonotonic --value); [ "$a" -le "$b" ]'
check "csf.service wants and is ordered after network-online.target" in_c 'systemctl show csf -p Wants --value | grep -qw network-online.target && systemctl show csf -p After --value | grep -qw network-online.target'
check "lfd.service is ordered after network-online.target and csf.service" in_c 'systemctl show lfd -p After --value | grep -qw network-online.target && systemctl show lfd -p After --value | grep -qw csf.service'
check "network-online.target was reached before csf.service started" in_c 'a=$(systemctl show network-online.target -p ActiveEnterTimestampMonotonic --value); b=$(systemctl show csf -p InactiveExitTimestampMonotonic --value); [ "$a" -gt 0 ] && [ "$a" -le "$b" ]'
res=$(reload_and_poll); echo "      reload after reboot: $res"
check "reload after a reboot also restores csf" has_csf

echo
echo "RESULT: $((n-fail))/$n passed"
exit $((fail ? 1 : 0))
