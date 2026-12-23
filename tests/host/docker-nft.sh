#!/bin/bash
# #
#   DOCKER=1 with csf on the nftables backend, against a real Docker daemon (or podman), in a podman container of its
#   own (own network namespace: nothing touches the host's rules).
#
#   usage (root, a host with podman and access to the image registries; no csf or docker install needed on the host):
#       [ENGINE=docker|podman] [DOCKER_FW=iptables|nftables] [V6=0|1] tests/host/docker-nft.sh <csf.tgz> [image]
#   <csf.tgz>  a csf package with the top directory csf/  (tar --transform 's,^src,csf,' -czf csf.tgz src)
#   [image]    default docker.io/almalinux/10-init   (docker.io/almalinux/9-init for AlmaLinux 9)
#   ENGINE     docker (default: docker-ce from Docker's repository) or podman (the distribution's podman and netavark)
#   DOCKER_FW  Docker's own firewall backend: iptables (Docker's default, through iptables-nft) or nftables
#              (daemon.json "firewall-backend"); docker only
#   V6         1 adds IPv6 (daemon.json ipv6 + fixed-cidr-v6, csf IPV6=1 and DOCKER_NETWORK6); docker only
#   TMPDIR     where podman stages the image it builds (default /var/tmp). On cPanel /var/tmp is a 1.4 GB loop device
#              (securetmp), too small for the docker image: set TMPDIR to a directory on a bigger disk
#
#   What it builds: an AlmaLinux image with the engine, nftables, iptables-nft and csf's perl dependencies; a container
#   booted with real systemd and --privileged (a container engine inside a container needs it) but --network none, so
#   its network namespace is its own. Inside that namespace the test makes an "outside" namespace (192.0.2.2/24,
#   fd00:e::2/64) with an HTTP server, the container's host side being 192.0.2.1 (fd00:e::1), and runs busybox
#   containers on the engine's default bridge and on a user-defined network. A published port (-p) and the outbound
#   masquerade are tested with csf off, with DOCKER=0, with DOCKER=1, and with DOCKER_DEVICE listing every bridge.
#   Output ends with RESULT: n/m passed. The container, its volumes and the built image are removed on exit; the
#   pulled base image and the busybox image are kept.
# #
set -u
PKG=${1:?usage: $0 <csf.tgz> [image]}
IMAGE=${2:-docker.io/almalinux/10-init}
ENGINE=${ENGINE:-docker}; DOCKER_FW=${DOCKER_FW:-iptables}; V6=${V6:-0}
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 2; }
command -v podman >/dev/null || { echo "podman not found"; exit 2; }
PKG=$(readlink -f "$PKG"); [ -f "$PKG" ] || { echo "$PKG not found"; exit 2; }
tar tzf "$PKG" | grep -q '^csf/csf.service$' || { echo "$PKG has no csf/csf.service"; exit 2; }
case $ENGINE in
  docker) CLI=docker; DEFNET=bridge; DEV0=docker0; DEVALL='docker0,br-+'; CUSTOMIF='br-*'; GW=172.17.0.1; NET4=172.17.0.0/16
          PKGS="dnf-plugins-core && dnf config-manager --add-repo https://download.docker.com/linux/rhel/docker-ce.repo && dnf -y install docker-ce docker-ce-cli containerd.io"
          VOLS="-v WORK/docker:/var/lib/docker:Z -v WORK/containerd:/var/lib/containerd:Z" ;;
  podman) CLI=podman; DEFNET=podman; DEV0=podman0; DEVALL='podman+'; CUSTOMIF='podman1'; GW=10.88.0.1; NET4=10.88.0.0/16
          PKGS="podman"; VOLS="-v WORK/containers:/var/lib/containers:Z"
          [ "$DOCKER_FW" = iptables ] || { echo "DOCKER_FW is for ENGINE=docker"; exit 2; }
          [ "$V6" = 0 ] || { echo "V6 is for ENGINE=docker"; exit 2; } ;;
  *) echo "ENGINE must be docker or podman"; exit 2 ;;
esac
TAG=$(echo "$IMAGE-$ENGINE" | tr '/:.' '___' | sed 's/^docker_io_//')
IMG=csftest-docker-$TAG; C=csftest-docker-$$
W=$(mktemp -d "${HOME:-/root}/csftest-docker-XXXXXX")
n=0; fail=0
ok()  { n=$((n+1)); echo "PASS  $*"; }
bad() { n=$((n+1)); fail=$((fail+1)); echo "FAIL  $*"; [ -n "${DETAIL:-}" ] && echo "      $DETAIL"; DETAIL=; }
check() { local name=$1; shift; if "$@"; then ok "$name"; else bad "$name"; fi; }
cleanup() {
    podman rm -f -v "$C" >/dev/null 2>&1; podman rmi -f "$IMG" >/dev/null 2>&1
    left=""; podman ps -a --format '{{.Names}}' | grep -q "^$C\$" && left="container $C "
    grep -q " $W" /proc/mounts && left="${left}mounts under $W "
    rm -rf "$W"
    [ -d "$W" ] && left="${left}directory $W "
    if [ -n "$left" ]; then echo "CLEANUP: left behind: $left"; else echo "CLEANUP: container, volumes and image removed"; fi
}
trap cleanup EXIT
S() { podman exec "$C" bash -c "$1"; }
in_c() { podman exec "$C" bash -c "$1" >/dev/null 2>&1; }
wait_for() { local what=$1 t=${2:-60} i=0; while [ $i -lt $((t*10)) ]; do S "$what" >/dev/null 2>&1 && return 0; sleep 0.1; i=$((i+1)); done; return 1; }

# the answers of the servers: the outside one, a container on the default bridge (published as 8080), one on a
# user-defined network (published as 8081), and a container with nothing published
c2e()  { S "$CLI exec $1 wget -q -O- -T 4 http://192.0.2.2/ 2>&1 | head -1"; }               # container -> outside
e2c()  { S "ip netns exec ext curl -s -m 4 http://192.0.2.1:$1/ 2>&1 | head -1"; }           # outside -> published port
c2e6() { S "$CLI exec $1 wget -q -O- -T 4 http://[fd00:e::2]/ 2>&1 | head -1"; }
e2c6() { S "ip netns exec ext curl -s -g -m 4 http://[fd00:e::1]:$1/ 2>&1 | head -1"; }
is()   { [ "$1" = "$2" ]; }
# every table that is not csf's, without counters: what the engine owns
others() { S 'for t in $(nft list tables | awk "\$3 != \"csf\" {print \$2\":\"\$3}"); do nft -s list table ${t%%:*} ${t#*:} 2>/dev/null | grep -v "^#"; done'; }

desc="$ENGINE"; [ "$ENGINE" = docker ] && desc="$desc, Docker firewall backend $DOCKER_FW"; [ "$V6" = 1 ] && desc="$desc, IPv6"
echo "== build ($IMAGE; $desc)"
podman image exists docker.io/library/busybox:latest || podman pull -q docker.io/library/busybox:latest >/dev/null || { echo "cannot pull busybox"; exit 2; }
podman save -o "$W/busybox.tar" docker.io/library/busybox:latest >/dev/null 2>&1
cp "$PKG" "$W/csf.tgz"
cat > "$W/Containerfile" <<EOF
FROM $IMAGE
RUN dnf -y install $PKGS iptables-nft nftables python3 perl perl-libwww-perl perl-LWP-Protocol-https perl-Time-HiRes perl-Math-BigInt iproute procps-ng tar gzip hostname cronie which findutils && dnf clean all
COPY csf.tgz /usr/src/csf.tgz
COPY busybox.tar /usr/src/busybox.tar
EOF
if ! podman build --network=host -q -t "$IMG" "$W" > "$W/build.log" 2>&1; then echo "build failed:"; tail -20 "$W/build.log"; exit 2; fi
echo "built"

echo "== boot: own network namespace, real systemd, real $ENGINE"
mkdir -p "$W/docker" "$W/containerd" "$W/containers"
# --privileged is what a container engine inside a container needs; --network none keeps every interface and rule it
# makes in the container's own network namespace. The engine's storage is a volume because overlayfs cannot be
# stacked on the container's own overlay.
# shellcheck disable=SC2086
podman run -d --name "$C" --network none --systemd=always --privileged ${VOLS//WORK/$W} "$IMG" > /dev/null || { echo "cannot start the container"; exit 2; }
wait_for 'systemctl is-system-running 2>/dev/null | grep -qE "running|degraded"' 90 || { echo "systemd did not come up"; podman logs "$C" | tail; exit 2; }
S "echo \"nft \$(nft --version | cut -d' ' -f2), iptables \$(iptables --version | cut -d' ' -f2-3), kernel \$(uname -r)\"; $CLI --version" | sed 's/^/      /'
if [ "$ENGINE" = docker ]; then
    S "mkdir -p /etc/docker; python3 -c 'import json; c={}
if \"$DOCKER_FW\" == \"nftables\": c[\"firewall-backend\"] = \"nftables\"
if \"$V6\" == \"1\": c.update({\"ipv6\": True, \"fixed-cidr-v6\": \"fd00:d0c:1::/64\"})
json.dump(c, open(\"/etc/docker/daemon.json\", \"w\"))'; cat /etc/docker/daemon.json; echo"| sed 's/^/      daemon.json: /'
    # Docker's nftables backend does not switch forwarding on by itself
    S 'sysctl -q -w net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1'
    S 'systemctl start docker' || { echo "dockerd did not start"; S 'journalctl -u docker --no-pager | tail -15'; exit 2; }
    wait_for 'docker info >/dev/null 2>&1' 60 || { echo "dockerd not answering"; exit 2; }
    S 'docker info 2>/dev/null | grep -i "firewall backend"' | sed 's/^ */      /'
    [ "$DOCKER_FW" = nftables ] && { S 'docker info 2>/dev/null | grep -qi "firewall backend: nftables"' || { echo "Docker did not take the nftables firewall backend"; exit 2; }; }
fi
S "$CLI load -i /usr/src/busybox.tar >/dev/null"

echo "== the outside: a namespace with an HTTP server at 192.0.2.2; this namespace is the host (192.0.2.1)"
S 'ip netns add ext; ip link add veth0 type veth peer name vext; ip link set vext netns ext
   ip addr add 192.0.2.1/24 dev veth0; ip -6 addr add fd00:e::1/64 dev veth0 nodad; ip link set veth0 up
   ip netns exec ext ip addr add 192.0.2.2/24 dev vext; ip netns exec ext ip -6 addr add fd00:e::2/64 dev vext nodad
   ip netns exec ext ip link set vext up; ip netns exec ext ip link set lo up
   ip netns exec ext ip route add default via 192.0.2.1; ip netns exec ext ip -6 route add default via fd00:e::1
   mkdir -p /srv/ext; echo EXTERNAL-OK > /srv/ext/index.html
   cd /srv/ext && nohup ip netns exec ext python3 -m http.server 80 --bind 192.0.2.2 >/tmp/ext.log 2>&1 &
   cd /srv/ext && nohup ip netns exec ext python3 -m http.server 80 --bind fd00:e::2 >/tmp/ext6.log 2>&1 &
   mkdir -p /srv/host; echo HOST-OK > /srv/host/index.html
   cd /srv/host && nohup python3 -m http.server 9000 --bind 0.0.0.0 >/tmp/host.log 2>&1 &
   sleep 1'
check "the outside server answers from the host side" is "$(S 'curl -s -m 3 http://192.0.2.2/')" EXTERNAL-OK
SRV='mkdir -p /www; echo %s > /www/index.html; httpd -f -p 80 -h /www'
NETOPT=""; [ "$V6" = 1 ] && NETOPT="--ipv6 --subnet fd00:d0c:2::/64"
S "$CLI run -d --name web -p 8080:80 busybox sh -c '$(printf "$SRV" CONTAINER-OK)' >/dev/null
   $CLI network create $NETOPT cnet >/dev/null
   $CLI run -d --name web2 --network cnet -p 8081:80 busybox sh -c '$(printf "$SRV" CUSTOM-OK)' >/dev/null
   $CLI run -d --name hidden busybox sh -c '$(printf "$SRV" HIDDEN-OK)' >/dev/null; sleep 2"
HIDDEN=$(S "$CLI inspect -f '{{(index .NetworkSettings.Networks \"$DEFNET\").IPAddress}}' hidden")
case $HIDDEN in [0-9]*.*) ;; *) echo "cannot find the address of the unpublished container [$HIDDEN]"; exit 2;; esac
CUSTOMDEV=$(S "ip -o -4 addr | awk '\$2 != \"$DEV0\" && \$2 ~ /^(br-|podman)/ {print \$2}' | head -1")
echo "      default bridge $DEV0, user-defined network on $CUSTOMDEV, engine tables: $(S 'nft list tables | awk "{print \$2\" \"\$3}" | tr "\n" "," ')"
# the control for the two "not reachable" checks below: the same address does answer from the host side
check "the unpublished container answers from the host side (so the later 'not reachable' checks mean something)" is "$(S "curl -s -m 4 http://$HIDDEN/")" HIDDEN-OK

echo "== control: $ENGINE alone, csf not loaded"
check "no csf table" in_c '! nft list table ip csf'
check "container -> outside (masquerade)"                  is "$(c2e web)"  EXTERNAL-OK
check "outside -> published port 8080 ($DEV0)"             is "$(e2c 8080)" CONTAINER-OK
check "user-defined network: container -> outside"         is "$(c2e web2)" EXTERNAL-OK
check "user-defined network: outside -> published 8081"    is "$(e2c 8081)" CUSTOM-OK
if [ "$V6" = 1 ]; then
check "IPv6: container -> outside"                         is "$(c2e6 web)"  EXTERNAL-OK
check "IPv6: outside -> published port 8080"               is "$(e2c6 8080)" CONTAINER-OK
check "IPv6: user-defined network: container -> outside"   is "$(c2e6 web2)" EXTERNAL-OK
check "IPv6: user-defined network: outside -> published 8081" is "$(e2c6 8081)" CUSTOM-OK
fi
others > "$W/others.before"

echo "== csf installed with the nftables backend (the installer runs in the booted container)"
podman exec "$C" bash -c 'cd /usr/src && tar xzf csf.tgz && cd csf && CSF_BACKEND=nft sh install.sh' > "$W/install.log" 2>&1
S "sed -i 's/^TESTING = .*/TESTING = \"0\"/; s/^LF_DAEMON = .*/LF_DAEMON = \"0\"/; s/^IPV6 = .*/IPV6 = \"$V6\"/; s/^NAT = .*/NAT = \"1\"/; s#^DOCKER_NETWORK4 = .*#DOCKER_NETWORK4 = \"$NET4\"#; s#^DOCKER_NETWORK6 = .*#DOCKER_NETWORK6 = \"fd00:d0c:1::/64\"#' /etc/csf/csf.conf"
check "csf.conf selects the nftables backend" in_c 'grep -q "^FIREWALL_BACKEND = \"nft\"" /etc/csf/csf.conf'
setdock() { S "sed -i 's/^DOCKER = .*/DOCKER = \"$1\"/; s/^DOCKER_DEVICE = .*/DOCKER_DEVICE = \"$2\"/' /etc/csf/csf.conf; csf -r > /tmp/csf-r.log 2>&1"; }
setdock 0 "$DEV0"
check "csf loaded (table ip csf)" in_c 'nft list table ip csf'
check "the engine's tables are not touched by csf -r (every other table identical, counters aside)" cmp -s "$W/others.before" <(others)

echo "== DOCKER=0: csf's FORWARD policy drop blocks the containers (why DOCKER=1 exists)"
check "container -> outside is blocked"                    is "$(c2e web)"  "wget: download timed out"
check "published port 8080 is blocked"                     test -z "$(e2c 8080)"
if [ "$V6" = 1 ]; then
check "IPv6: published port 8080 is blocked"               test -z "$(e2c6 8080)"
fi

echo "== DOCKER=1, DOCKER_DEVICE=$DEV0 (the default bridge only)"
setdock 1 "$DEV0"
check "the FORWARD chain accepts DNATed traffic into $DEV0 (ct status dnat)" in_c "nft list chain ip csf FORWARD | grep -q 'oifname \"$DEV0\" ct status dnat'"
check "container -> outside"                               is "$(c2e web)"  EXTERNAL-OK
check "outside -> published port 8080 (the engine's DNAT, accepted by csf's ct status dnat rule)" is "$(e2c 8080)" CONTAINER-OK
check "user-defined network is still blocked (its bridge is not in DOCKER_DEVICE): container -> outside" is "$(c2e web2)" "wget: download timed out"
check "user-defined network is still blocked: published 8081" test -z "$(e2c 8081)"

echo "== DOCKER=1, DOCKER_DEVICE=\"$DEVALL\""
setdock 1 "$DEVALL"
check "csf.conf accepted the setting, rules written for every bridge" in_c "nft list chain ip csf FORWARD | grep -qE 'iifname \"${DEVALL##*,}' && nft list chain ip csf FORWARD | grep -q 'ct status dnat'"
check "default bridge: container -> outside"               is "$(c2e web)"  EXTERNAL-OK
check "default bridge: outside -> published port 8080"     is "$(e2c 8080)" CONTAINER-OK
check "user-defined network: container -> outside"         is "$(c2e web2)" EXTERNAL-OK
check "user-defined network: outside -> published 8081"    is "$(e2c 8081)" CUSTOM-OK
if [ "$V6" = 1 ]; then
check "IPv6: csf's ip6 FORWARD has the same rules"         in_c "nft list chain ip6 csf FORWARD | grep -q 'ct status dnat'"
check "IPv6: container -> outside"                         is "$(c2e6 web)"  EXTERNAL-OK
check "IPv6: outside -> published port 8080"               is "$(e2c6 8080)" CONTAINER-OK
check "IPv6: user-defined network: container -> outside"   is "$(c2e6 web2)" EXTERNAL-OK
check "IPv6: user-defined network: outside -> published 8081" is "$(e2c6 8081)" CUSTOM-OK
fi
check "an unpublished container is not reachable from outside (csf's DNAT accept does not open it; the engine's drop agrees)" test -z "$(S "ip netns exec ext curl -s -m 4 http://$HIDDEN/ 2>&1 | head -1")"
check "an unpublished port of a published container is not reachable (8080 forwards to 80 only)" test -z "$(S "ip netns exec ext curl -s -m 4 http://$HIDDEN:8080/ 2>&1 | head -1")"
check "an invalid DOCKER_DEVICE entry is refused with a warning, not written into a rule" in_c "sed -i 's/^DOCKER_DEVICE = .*/DOCKER_DEVICE = \"$DEV0;x,$DEVALL\"/' /etc/csf/csf.conf; csf -r 2>&1 | grep -q 'invalid device name'; rc=\$?; sed -i 's/^DOCKER_DEVICE = .*/DOCKER_DEVICE = \"$DEVALL\"/' /etc/csf/csf.conf; csf -r >/dev/null 2>&1; exit \$rc"
check "after that, the same rules are back and the published port works" is "$(e2c 8080)" CONTAINER-OK

echo "== a bridge that is not in DOCKER_DEVICE, opened with csfpost.sh (the recipe in the user guide)"
S "sed -i 's/^DOCKER_DEVICE = .*/DOCKER_DEVICE = \"$DEV0\"/' /etc/csf/csf.conf
cat > /etc/csf/csfpost.sh <<EOT
#!/bin/bash
nft add rule ip csf FORWARD iifname \"$CUSTOMIF\" accept
nft add rule ip csf FORWARD oifname \"$CUSTOMIF\" ct state related,established accept
nft add rule ip csf FORWARD oifname \"$CUSTOMIF\" ct status dnat accept
EOT
chmod 700 /etc/csf/csfpost.sh; csf -r >/dev/null 2>&1"
check "csfpost.sh rules are in csf's FORWARD chain after csf -r" in_c "nft list chain ip csf FORWARD | grep -qF 'oifname \"$CUSTOMIF\" ct status dnat'"
check "user-defined network: container -> outside"         is "$(c2e web2)" EXTERNAL-OK
check "user-defined network: outside -> published 8081"    is "$(e2c 8081)" CUSTOM-OK
S "rm -f /etc/csf/csfpost.sh; sed -i 's/^DOCKER_DEVICE = .*/DOCKER_DEVICE = \"$DEVALL\"/' /etc/csf/csf.conf; csf -r >/dev/null 2>&1"

echo "== csf and $ENGINE restarting under each other"
S 'ip netns exec ext bash -c "exec 3<>/dev/tcp/192.0.2.1/8080; sleep 4; printf \"GET / HTTP/1.0\r\n\r\n\" >&3; timeout 4 cat <&3" > /tmp/held.out 2>&1 &
   sleep 1; csf -r >/dev/null 2>&1; wait'
check "a connection opened before csf -r survives it (established traffic, csf's table replaced underneath)" in_c 'grep -q CONTAINER-OK /tmp/held.out'
if [ "$ENGINE" = docker ]; then
    S 'systemctl restart docker; sleep 5; docker start web web2 hidden >/dev/null 2>&1; sleep 2'; what="Docker restarted"
else
    # podman has no daemon: restarting the containers makes netavark tear down and set up their rules again
    S 'podman restart -t 2 web web2 hidden >/dev/null 2>&1; sleep 2'; what="containers restarted (netavark rules rebuilt)"
fi
check "csf running, $what: published port works without reloading csf" is "$(e2c 8080)" CONTAINER-OK
check "csf running, $what: user-defined network works" is "$(e2c 8081)" CUSTOM-OK
check "csf running, $what: container -> outside"        is "$(c2e web)"   EXTERNAL-OK
others > "$W/others.before"
S 'csf -r >/dev/null 2>&1'
check "csf restarted with $ENGINE running: the engine's tables are untouched" cmp -s "$W/others.before" <(others)
check "and traffic still passes after the csf restart"             is "$(e2c 8080)" CONTAINER-OK
S 'csf -x >/dev/null 2>&1'
check "csf -x (stop) removes csf's tables"                         in_c '! nft list table ip csf'
check "and leaves the engine's tables identical"                   cmp -s "$W/others.before" <(others)
check "with csf stopped the published port still works ($ENGINE alone)" is "$(e2c 8080)" CONTAINER-OK
S 'csf -e >/dev/null 2>&1; csf -r >/dev/null 2>&1'

echo "== the host side of the bridge (INPUT: a container talking to a service on the host)"
check "container -> host service on the bridge address is blocked by csf's INPUT policy" test "$(S "$CLI exec web wget -q -O- -T 3 http://$GW:9000/ 2>&1 | head -1")" != HOST-OK
S "sed -i 's/^ETH_DEVICE_SKIP = .*/ETH_DEVICE_SKIP = \"$DEV0\"/' /etc/csf/csf.conf; csf -r >/dev/null 2>&1"
check "with ETH_DEVICE_SKIP=\"$DEV0\" the container reaches the host service" is "$(S "$CLI exec web wget -q -O- -T 4 http://$GW:9000/ 2>&1 | head -1")" HOST-OK
S 'sed -i "s/^ETH_DEVICE_SKIP = .*/ETH_DEVICE_SKIP = \"\"/" /etc/csf/csf.conf; csf -r >/dev/null 2>&1'

echo "== csf.deny and a published port"
S 'echo 192.0.2.2 >> /etc/csf/csf.deny; csf -r >/dev/null 2>&1'
if [ -z "$(e2c 8080)" ]; then echo "INFO  an address in csf.deny cannot reach a published port"; else echo "INFO  an address in csf.deny CAN still reach a published port (csf block lists are applied to INPUT, not to forwarded traffic; the iptables backend does the same)"; fi
S 'sed -i "/^192.0.2.2/d" /etc/csf/csf.deny; csf -r >/dev/null 2>&1'

echo
echo "RESULT: $((n-fail))/$n passed"
[ "$fail" = 0 ]
