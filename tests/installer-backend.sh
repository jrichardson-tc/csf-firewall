#!/bin/bash
# #
#   csf_select_backend (src/global.sh): CSF_BACKEND=nft on a NEW install sets FIREWALL_BACKEND, never on an upgrade.
#   Works on a copy of global.sh whose csf.conf path points into a temp dir; nothing outside it is touched.
#   usage: tests/installer-backend.sh        exit 0 = all pass
# #
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
fail=0
sed "s#^CSF_CONF=\"/etc/csf/csf.conf\"#CSF_CONF=\"$T/csf.conf\"#" "$HERE/../src/global.sh" > "$T/global.sh"
sed "s#/usr/sbin/nft#/nonexistent/nft#; s#command -v nft#command -v nonexistent-nft#" "$T/global.sh" > "$T/global.nonft.sh"

# runs in its own bash so that global.sh's use of $0 (script directory) sees an absolute path
cat > "$T/inner.sh" <<'INNER'
#!/bin/bash
g=$1; pre=$2; want=$3; dry=$4
cd "$(dirname "$0")" || exit 1
argDryrun=$dry; export argDryrun
. "./$g" >/dev/null
[ "$pre" = 0 ] && printf 'FIREWALL_BACKEND = "iptables"\nNFT = "/usr/sbin/nft"\n' > ./csf.conf   # the installer copies the shipped conf here
CSF_BACKEND=$want csf_select_backend 2>&1
echo "RESULT=$(grep '^FIREWALL_BACKEND' ./csf.conf)"
INNER

# case <name> <global.sh to use> <conf present before sourcing 0|1> <CSF_BACKEND> <dryrun> <expected FIREWALL_BACKEND> <expected output regex or ->
case_() {
  local name=$1 g=$2 pre=$3 want=$4 dry=$5 expect=$6 rx=$7
  rm -f "$T/csf.conf"
  [ "$pre" = 1 ] && printf 'FIREWALL_BACKEND = "iptables"\nNFT = "/usr/sbin/nft"\n' > "$T/csf.conf"
  local out
  out=$( bash "$T/inner.sh" "$g" "$pre" "$want" "$dry" 2>&1 | sed 's/\x1b\[[0-9;]*m//g' )
  local got; got=$(printf '%s\n' "$out" | sed -n 's/^RESULT=FIREWALL_BACKEND = "\(.*\)"/\1/p')
  if [ "$got" = "$expect" ] && { [ "$rx" = - ] || printf '%s\n' "$out" | grep -qE "$rx"; }; then echo "  PASS  $name"
  else echo "  FAIL  $name (got backend [$got], wanted [$expect])"; printf '%s\n' "$out" | head -4; fail=1; fi
}

case_ "new install, CSF_BACKEND=nft"                    global.sh        0 nft      false nft       'FIREWALL_BACKEND='
case_ "new install, CSF_BACKEND=iptables"               global.sh        0 iptables false iptables  -
case_ "new install, unset"                              global.sh        0 ""       false iptables  -
case_ "upgrade: CSF_BACKEND=nft is ignored, with a note" global.sh       1 nft      false iptables  'upgrade'
case_ "invalid value is rejected"                       global.sh        0 bogus    false iptables  'not valid'
case_ "dry run changes nothing"                         global.sh        0 nft      true  iptables  'Drymode'
case_ "nft not installed: stays iptables, says so"      global.nonft.sh  0 nft      false iptables  'nft command is not installed'

# every installer calls it, after csf.conf has been copied into place
for f in "$HERE"/../src/install.*.sh; do
  if grep -q '^csf_select_backend$' "$f" && [ "$(grep -n 'csf_select_backend$' "$f" | head -1 | cut -d: -f1)" -gt "$(grep -n 'cp -avf csf.*conf /etc/csf' "$f" | head -1 | cut -d: -f1)" ]; then echo "  PASS  $(basename "$f") calls csf_select_backend after copying csf.conf"
  else echo "  FAIL  $(basename "$f") does not call csf_select_backend after the conf copy"; fail=1; fi
done
# os.pl switches the iptables alternatives to iptables-nft, except for CSF_BACKEND=nft (run in a temp cwd with a fake update-alternatives)
if [ -e /usr/sbin/iptables-nft ]; then
  mkdir -p "$T/bin" "$T/os"; cp "$HERE/../src/csf.generic.conf" "$T/os/"
  printf '#!/bin/sh\necho "$@" >> %s/os/calls\n' "$T" > "$T/bin/update-alternatives"; chmod +x "$T/bin/update-alternatives"
  for b in "" iptables nft; do
    rm -f "$T/os/calls"; ( cd "$T/os" && PATH="$T/bin:$PATH" CSF_BACKEND=$b perl "$HERE/../src/os.pl" >/dev/null 2>&1 )
    n=0; [ -e "$T/os/calls" ] && n=$(wc -l < "$T/os/calls"); want=2; [ "$b" = nft ] && want=0
    if [ "$n" -ge "$want" ] && { [ "$want" -ne 0 ] || [ "$n" -eq 0 ]; }; then echo "  PASS  os.pl CSF_BACKEND='$b': $n update-alternatives calls"; else echo "  FAIL  os.pl CSF_BACKEND='$b': $n calls, wanted ${want}"; fail=1; fi
  done
else echo "  SKIP  os.pl alternatives (no /usr/sbin/iptables-nft here)"; fi
exit $fail
