#!/bin/bash
# #
#   DOCKER=1 with csf on the nftables backend, against a real Docker daemon, in a podman container of its own (own
#   network namespace: nothing touches the host's rules).
#
#   usage (root, a host with podman and access to the image registries; no csf or docker install needed on the host):
#       tests/host/docker-nft.sh <csf.tgz> [image]
#   <csf.tgz>  a csf package with the top directory csf/  (tar --transform 's,^src,csf,' -czf csf.tgz src)
#   [image]    default docker.io/almalinux/10-init   (docker.io/almalinux/9-init for AlmaLinux 9)
#
#   What it builds: an AlmaLinux image with docker-ce (Docker's own repository), iptables-nft and csf's perl
#   dependencies; a container booted with real systemd and --privileged (dockerd needs it) but --network none, so its
#   network namespace is its own. Inside that namespace the test makes an "outside" namespace (192.0.2.2/24) with an
#   HTTP server, the container's host side being 192.0.2.1, and runs busybox containers on Docker's default bridge
#   (docker0) and on a user-defined network. A published port (-p) and the outbound masquerade are tested with csf
#   off, with DOCKER=0, with DOCKER=1, and with DOCKER_DEVICE listing the user-defined bridges.
#   Output ends with RESULT: n/m passed. The container, its volumes and the built image are removed on exit; the
#   pulled base image and the busybox image are kept.
# #
set -u
PKG=${1:?usage: $0 <csf.tgz> [image]}
IMAGE=${2:-docker.io/almalinux/10-init}
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 2; }
command -v podman >/dev/null || { echo "podman not found"; exit 2; }
PKG=$(readlink -f "$PKG"); [ -f "$PKG" ] || { echo "$PKG not found"; exit 2; }
tar tzf "$PKG" | grep -q '^csf/csf.service$' || { echo "$PKG has no csf/csf.service"; exit 2; }
TAG=$(echo "$IMAGE" | tr '/:.' '___' | sed 's/^docker_io_//')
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

# the answers of the servers: the outside one, a container on docker0 (published as 8080), one on a user-defined
# network (published as 8081), and a container with nothing published
c2e()  { S "docker exec $1 wget -q -O- -T 4 http://192.0.2.2/ 2>&1 | head -1"; }               # container -> outside
e2c()  { S "ip netns exec ext curl -s -m 4 http://192.0.2.1:$1/ 2>&1 | head -1"; }             # outside -> published port
is()   { [ "$1" = "$2" ]; }

echo "== build ($IMAGE)"
podman image exists docker.io/library/busybox:latest || podman pull -q docker.io/library/busybox:latest >/dev/null || { echo "cannot pull busybox"; exit 2; }
podman save -o "$W/busybox.tar" docker.io/library/busybox:latest >/dev/null 2>&1
cp "$PKG" "$W/csf.tgz"
REPO_OS=rhel
cat > "$W/Containerfile" <<EOF
FROM $IMAGE
RUN dnf -y install dnf-plugins-core && dnf config-manager --add-repo https://download.docker.com/linux/$REPO_OS/docker-ce.repo && dnf -y install docker-ce docker-ce-cli containerd.io iptables-nft nftables python3 perl perl-libwww-perl perl-LWP-Protocol-https perl-Time-HiRes perl-Math-BigInt iproute procps-ng tar gzip hostname cronie which findutils && dnf clean all
COPY csf.tgz /usr/src/csf.tgz
COPY busybox.tar /usr/src/busybox.tar
EOF
if ! podman build --network=host -q -t "$IMG" "$W" > "$W/build.log" 2>&1; then echo "build failed:"; tail -20 "$W/build.log"; exit 2; fi
echo "built"

echo "== boot: own network namespace, real systemd, real dockerd"
mkdir -p "$W/docker" "$W/containerd"
# --privileged is what dockerd inside a container needs; --network none keeps every interface and rule it makes in the
# container's own network namespace. /var/lib/docker and /var/lib/containerd are volumes because overlayfs cannot be
# stacked on the container's own overlay.
podman run -d --name "$C" --network none --systemd=always --privileged \
    -v "$W/docker":/var/lib/docker:Z -v "$W/containerd":/var/lib/containerd:Z "$IMG" > /dev/null || { echo "cannot start the container"; exit 2; }
wait_for 'systemctl is-system-running 2>/dev/null | grep -qE "running|degraded"' 90 || { echo "systemd did not come up"; podman logs "$C" | tail; exit 2; }
S 'echo "nft $(nft --version | cut -d" " -f2), iptables $(iptables --version | cut -d" " -f2-3), kernel $(uname -r)"; docker --version' | sed 's/^/      /'
S 'systemctl start docker' || { echo "dockerd did not start"; S 'journalctl -u docker --no-pager | tail -15'; exit 2; }
wait_for 'docker info >/dev/null 2>&1' 60 || { echo "dockerd not answering"; exit 2; }
S 'docker load -i /usr/src/busybox.tar >/dev/null'
S 'docker info 2>/dev/null | grep -i "firewall backend"' | sed 's/^ */      /'

echo "== the outside: a namespace with an HTTP server at 192.0.2.2; this namespace is the host (192.0.2.1)"
S 'ip netns add ext; ip link add veth0 type veth peer name vext; ip link set vext netns ext
   ip addr add 192.0.2.1/24 dev veth0; ip link set veth0 up
   ip netns exec ext ip addr add 192.0.2.2/24 dev vext; ip netns exec ext ip link set vext up; ip netns exec ext ip link set lo up
   ip netns exec ext ip route add default via 192.0.2.1
   mkdir -p /srv/ext; echo EXTERNAL-OK > /srv/ext/index.html
   cd /srv/ext && nohup ip netns exec ext python3 -m http.server 80 --bind 192.0.2.2 >/tmp/ext.log 2>&1 &
   mkdir -p /srv/host; echo HOST-OK > /srv/host/index.html
   cd /srv/host && nohup python3 -m http.server 9000 --bind 0.0.0.0 >/tmp/host.log 2>&1 &
   sleep 1'
check "the outside server answers from the host side" is "$(S 'curl -s -m 3 http://192.0.2.2/')" EXTERNAL-OK
SRV='mkdir -p /www; echo %s > /www/index.html; httpd -f -p 80 -h /www'
S "docker run -d --name web -p 8080:80 busybox sh -c '$(printf "$SRV" CONTAINER-OK)' >/dev/null
   docker network create cnet >/dev/null
   docker run -d --name web2 --network cnet -p 8081:80 busybox sh -c '$(printf "$SRV" CUSTOM-OK)' >/dev/null
   docker run -d --name hidden busybox sh -c '$(printf "$SRV" HIDDEN-OK)' >/dev/null; sleep 2"
HIDDEN=$(S "docker inspect -f '{{(index .NetworkSettings.Networks \"bridge\").IPAddress}}' hidden")
case $HIDDEN in 172.*) ;; *) echo "cannot find the address of the unpublished container [$HIDDEN]"; exit 2;; esac
# the control for the two "not reachable" checks below: the same address does answer from the host side
check "the unpublished container answers from the host side (so the later 'not reachable' checks mean something)" is "$(S "curl -s -m 4 http://$HIDDEN/")" HIDDEN-OK

echo "== control: Docker alone, csf not loaded"
check "no csf table" in_c '! nft list table ip csf'
check "container -> outside (masquerade)"                  is "$(c2e web)"  EXTERNAL-OK
check "outside -> published port 8080 (docker0)"           is "$(e2c 8080)" CONTAINER-OK
check "user-defined network: container -> outside"         is "$(c2e web2)" EXTERNAL-OK
check "user-defined network: outside -> published 8081"    is "$(e2c 8081)" CUSTOM-OK
S 'nft -s list table ip filter | grep -v "^#" > /tmp/docker-filter.before; nft -s list table ip nat | grep -v "^#" > /tmp/docker-nat.before'

echo "== csf installed with the nftables backend (the installer runs in the booted container)"
podman exec "$C" bash -c 'cd /usr/src && tar xzf csf.tgz && cd csf && CSF_BACKEND=nft sh install.sh' > "$W/install.log" 2>&1
S 'sed -i "s/^TESTING = .*/TESTING = \"0\"/; s/^LF_DAEMON = .*/LF_DAEMON = \"0\"/; s/^IPV6 = .*/IPV6 = \"0\"/; s/^NAT = .*/NAT = \"1\"/" /etc/csf/csf.conf'
check "csf.conf selects the nftables backend" in_c 'grep -q "^FIREWALL_BACKEND = \"nft\"" /etc/csf/csf.conf'
setdock() { S "sed -i 's/^DOCKER = .*/DOCKER = \"$1\"/; s/^DOCKER_DEVICE = .*/DOCKER_DEVICE = \"$2\"/' /etc/csf/csf.conf; csf -r > /tmp/csf-r.log 2>&1"; }
setdock 0 docker0
check "csf loaded (table ip csf)" in_c 'nft list table ip csf'
check "Docker's tables are not touched by csf -r (ip filter and ip nat identical, counters aside)" in_c 'nft -s list table ip filter | grep -v "^#" | diff - /tmp/docker-filter.before && nft -s list table ip nat | grep -v "^#" | diff - /tmp/docker-nat.before'

echo "== DOCKER=0: csf's FORWARD policy drop blocks the containers (why DOCKER=1 exists)"
check "container -> outside is blocked"                    is "$(c2e web)"  "wget: download timed out"
check "published port 8080 is blocked"                     test -z "$(e2c 8080)"

echo "== DOCKER=1, DOCKER_DEVICE=docker0 (the default)"
setdock 1 docker0
check "the FORWARD chain accepts DNATed traffic into docker0 (ct status dnat)" in_c 'nft list chain ip csf FORWARD | grep -q "oifname \"docker0\" ct status dnat"'
check "container -> outside"                               is "$(c2e web)"  EXTERNAL-OK
check "outside -> published port 8080 (Docker's DNAT, accepted by csf's ct status dnat rule)" is "$(e2c 8080)" CONTAINER-OK
check "user-defined network is still blocked (its bridge is not in DOCKER_DEVICE): container -> outside" is "$(c2e web2)" "wget: download timed out"
check "user-defined network is still blocked: published 8081" test -z "$(e2c 8081)"

echo "== DOCKER=1, DOCKER_DEVICE=\"docker0,br-+\""
setdock 1 'docker0,br-+'
check "csf.conf accepted the list, rules written for br-*" in_c 'nft list chain ip csf FORWARD | grep -qE "iifname \"br-\*\" oifname != \"br-\*\" counter .*accept"'
check "docker0: container -> outside"                      is "$(c2e web)"  EXTERNAL-OK
check "docker0: outside -> published port 8080"            is "$(e2c 8080)" CONTAINER-OK
check "user-defined network: container -> outside"         is "$(c2e web2)" EXTERNAL-OK
check "user-defined network: outside -> published 8081"    is "$(e2c 8081)" CUSTOM-OK
check "an unpublished container is not reachable from outside (csf's DNAT accept does not open it; Docker's drop agrees)" test -z "$(S "ip netns exec ext curl -s -m 4 http://$HIDDEN/ 2>&1 | head -1")"
check "an unpublished port of a published container is not reachable (8080 forwards to 80 only)" test -z "$(S "ip netns exec ext curl -s -m 4 http://$HIDDEN:8080/ 2>&1 | head -1")"
check "an invalid DOCKER_DEVICE entry is refused with a warning, not written into a rule" in_c 'sed -i "s/^DOCKER_DEVICE = .*/DOCKER_DEVICE = \"docker0;x,br-+\"/" /etc/csf/csf.conf; csf -r 2>&1 | grep -q "invalid device name"; rc=$?; sed -i "s/^DOCKER_DEVICE = .*/DOCKER_DEVICE = \"docker0,br-+\"/" /etc/csf/csf.conf; csf -r >/dev/null 2>&1; exit $rc'
check "after that, the same rules are back and the published port works" is "$(e2c 8080)" CONTAINER-OK

echo "== a bridge that is not in DOCKER_DEVICE, opened with csfpost.sh (the recipe in the user guide)"
S 'sed -i "s/^DOCKER_DEVICE = .*/DOCKER_DEVICE = \"docker0\"/" /etc/csf/csf.conf
cat > /etc/csf/csfpost.sh <<EOT
#!/bin/bash
nft add rule ip csf FORWARD iifname "br-*" accept
nft add rule ip csf FORWARD oifname "br-*" ct state related,established accept
nft add rule ip csf FORWARD oifname "br-*" ct status dnat accept
EOT
chmod 700 /etc/csf/csfpost.sh; csf -r >/dev/null 2>&1'
check "csfpost.sh rules are in csf's FORWARD chain after csf -r" in_c 'nft list chain ip csf FORWARD | grep -q "oifname \"br-\*\" ct status dnat"'
check "user-defined network: container -> outside"         is "$(c2e web2)" EXTERNAL-OK
check "user-defined network: outside -> published 8081"    is "$(e2c 8081)" CUSTOM-OK
S 'rm -f /etc/csf/csfpost.sh; sed -i "s/^DOCKER_DEVICE = .*/DOCKER_DEVICE = \"docker0,br-+\"/" /etc/csf/csf.conf; csf -r >/dev/null 2>&1'

echo "== csf and Docker restarting under each other"
S 'ip netns exec ext bash -c "exec 3<>/dev/tcp/192.0.2.1/8080; sleep 4; printf \"GET / HTTP/1.0\r\n\r\n\" >&3; timeout 4 cat <&3" > /tmp/held.out 2>&1 &
   sleep 1; csf -r >/dev/null 2>&1; wait'
check "a connection opened before csf -r survives it (established traffic, csf's table replaced underneath)" in_c 'grep -q CONTAINER-OK /tmp/held.out'
S 'systemctl restart docker; sleep 5; docker start web web2 hidden >/dev/null 2>&1; sleep 2'
check "csf running, Docker restarted: published port works without reloading csf" is "$(e2c 8080)" CONTAINER-OK
check "csf running, Docker restarted: user-defined network works" is "$(e2c 8081)" CUSTOM-OK
check "csf running, Docker restarted: container -> outside"        is "$(c2e web)"   EXTERNAL-OK
S 'csf -r >/dev/null 2>&1'
check "csf restarted with Docker running: Docker's rules are still there (ip filter DOCKER chain)" in_c 'nft list chain ip filter DOCKER'
check "and traffic still passes after the csf restart"             is "$(e2c 8080)" CONTAINER-OK
S 'csf -x >/dev/null 2>&1'
check "csf -x (stop) removes csf's tables and leaves Docker's"     in_c '! nft list table ip csf && nft list table ip filter'
check "with csf stopped the published port still works (Docker alone)" is "$(e2c 8080)" CONTAINER-OK
S 'csf -e >/dev/null 2>&1; csf -r >/dev/null 2>&1'

echo "== the host side of the bridge (INPUT: a container talking to a service on the host)"
check "container -> host service on the bridge address is blocked by csf's INPUT policy" test "$(S 'docker exec web wget -q -O- -T 3 http://172.17.0.1:9000/ 2>&1 | head -1')" != HOST-OK
S 'sed -i "s/^ETH_DEVICE_SKIP = .*/ETH_DEVICE_SKIP = \"docker0\"/" /etc/csf/csf.conf; csf -r >/dev/null 2>&1'
check "with ETH_DEVICE_SKIP=\"docker0\" the container reaches the host service" is "$(S 'docker exec web wget -q -O- -T 4 http://172.17.0.1:9000/ 2>&1 | head -1')" HOST-OK
S 'sed -i "s/^ETH_DEVICE_SKIP = .*/ETH_DEVICE_SKIP = \"\"/" /etc/csf/csf.conf; csf -r >/dev/null 2>&1'

echo "== csf.deny and a published port"
S 'echo 192.0.2.2 >> /etc/csf/csf.deny; csf -r >/dev/null 2>&1'
if [ -z "$(e2c 8080)" ]; then echo "INFO  an address in csf.deny cannot reach a published port"; else echo "INFO  an address in csf.deny CAN still reach a published port (csf block lists are applied to INPUT, not to forwarded traffic; the iptables backend does the same)"; fi
S 'sed -i "/^192.0.2.2/d" /etc/csf/csf.deny; csf -r >/dev/null 2>&1'

echo
echo "RESULT: $((n-fail))/$n passed"
[ "$fail" = 0 ]
