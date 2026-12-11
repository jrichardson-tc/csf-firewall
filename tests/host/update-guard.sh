#!/bin/bash
# #
#   `csf -u` must not replace an nftables install with a package that has no nftables backend.
#
#   usage (as root, on a TEST host that has csf installed from this tree with FIREWALL_BACKEND = "nft"):
#
#       tests/host/update-guard.sh <csf-without-nft.tgz> <csf-with-nft.tgz>
#
#   The two packages have the layout of the real download (csf.tgz extracts to a directory called csf/ that holds
#   install.sh). Build them from git, for example:
#
#       git archive --format=tar.gz --prefix=csf/ c0d75db89:src -o /root/csf-without-nft.tgz       # upstream-like
#       tar czf /root/csf-with-nft.tgz --transform 's,^src,csf,' src                                 # this tree
#
#   What it does: serves the packages from 127.0.0.1:8099, points csf's download server at it (a made-up name,
#   download.csftest, in /etc/hosts and /etc/csf/downloadservers; URLGET = "1" for plain http), then
#     1. offers a newer version whose package has no NFT.pm: `csf -u` must refuse, exit 1, change no file, leave nothing in /usr/src
#     2. offers a newer version whose package has NFT.pm: `csf -u` must install it and keep FIREWALL_BACKEND = "nft"
#   Everything it changed is restored on exit, also on error. Step 2 reinstalls csf (and restarts csf and lfd).
# #
set -u
[ "$(id -u)" = 0 ] || { echo "must run as root"; exit 2; }
[ $# = 2 ] && [ -f "$1" ] && [ -f "$2" ] || { sed -n 3,20p "$0"; exit 2; }
WITHOUT=$(readlink -f "$1"); WITH=$(readlink -f "$2")
grep -q '^FIREWALL_BACKEND = "nft"' /etc/csf/csf.conf || { echo "FIREWALL_BACKEND must be \"nft\" on this host"; exit 2; }
tar tzf "$WITHOUT" | grep -q 'Firewall/NFT.pm' && { echo "$WITHOUT contains NFT.pm; it must be the package WITHOUT the backend"; exit 2; }
tar tzf "$WITH"    | grep -q 'Firewall/NFT.pm' || { echo "$WITH has no NFT.pm; it must be the package WITH the backend"; exit 2; }

fail=0
ok()  { echo "  PASS  $*"; }
bad() { echo "  FAIL  $*"; fail=1; }

WORK=$(mktemp -d /root/csf-updtest.XXXXXX)
cp -a /etc/hosts "$WORK/hosts"; cp -a /etc/csf/downloadservers "$WORK/downloadservers"; cp -a /etc/csf/csf.conf "$WORK/csf.conf"
SRVPID=
cleanup()
{
    [ -n "$SRVPID" ] && kill "$SRVPID" 2>/dev/null
    cp -a "$WORK/hosts" /etc/hosts; cp -a "$WORK/downloadservers" /etc/csf/downloadservers
    urlget=$(grep '^URLGET' "$WORK/csf.conf"); sed -i "s/^URLGET = .*/$urlget/" /etc/csf/csf.conf
    rm -rf "$WORK"
}
trap cleanup EXIT

mkdir -p "$WORK/srv/csf"
echo "127.0.0.1 download.csftest" >> /etc/hosts
echo "download.csftest:8099" > /etc/csf/downloadservers
sed -i 's/^URLGET = .*/URLGET = "1"/' /etc/csf/csf.conf
( cd "$WORK/srv" && exec python3 -m http.server 8099 --bind 127.0.0.1 >/dev/null 2>&1 ) & SRVPID=$!
sleep 1

echo "1. package without the nftables backend"
cp "$WITHOUT" "$WORK/srv/csf.tgz"; echo 99.01 > "$WORK/srv/csf/version.txt"
md5sum /usr/sbin/csf /usr/sbin/lfd /etc/csf/version.txt /etc/csf/csf.conf > "$WORK/before.md5"
out=$(csf -u 2>&1); rc=$?
echo "$out" | grep -q 'Updating CSF from' && ok "an update was offered and downloaded" || bad "no update was offered: $out"
[ $rc = 1 ] && ok "csf -u exits 1" || bad "csf -u exit status $rc"
echo "$out" | grep -q 'no nftables backend' && ok "the refusal says why" || bad "no refusal message"
md5sum -c "$WORK/before.md5" >/dev/null 2>&1 && ok "csf, lfd, version.txt and csf.conf are unchanged" || bad "a file changed"
[ -z "$(ls -d /usr/src/csf* 2>/dev/null)" ] && ok "nothing left in /usr/src" || bad "left in /usr/src: $(ls -d /usr/src/csf*)"

echo "2. package with the nftables backend"
cp "$WITH" "$WORK/srv/csf.tgz"; echo 99.02 > "$WORK/srv/csf/version.txt"
out=$(csf -u 2>&1); rc=$?
[ $rc = 0 ] && ok "csf -u exits 0" || bad "csf -u exit status $rc: $(echo "$out" | tail -3)"
echo "$out" | grep -q 'Update complete' && ok "update completed" || bad "no completion message"
grep -q '^FIREWALL_BACKEND = "nft"' /etc/csf/csf.conf && ok "FIREWALL_BACKEND is still nft" || bad "backend changed"
sleep 5
nft list chain ip csf INPUT >/dev/null 2>&1 && ok "the ip csf table is loaded after the update" || bad "csf table missing after the update"

echo
[ $fail = 0 ] && echo "ALL PASSED" || echo "FAILURES"
exit $fail
