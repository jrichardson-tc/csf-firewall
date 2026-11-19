#!/bin/bash
# #
#   nft dry-run wrapper for the csf nftables backend.
#   
#   Point csf.conf at this script instead of the real binary:
#
#       NFT = "/path/to/nft-dryrun.sh"
#
#   Every ruleset csf would load (`nft -f -`) is saved to a file and validated with
#   `nft -c`, which makes the KERNEL check it (types, hooks, missing modules, ...)
#   without applying anything. Everything else (list, delete handle, ...) is passed
#   through to the real nft untouched.
#   
#   So `csf -r` reports success or the exact error, and your live firewall does not
#   change. This is the safe first step on a new host.
#   
#   Notes
#     - Run as root. Stop lfd first: with nothing loaded it will keep asking csf to restart.
#     - Saved scripts: ${NFT_DRYRUN_DIR:-/var/tmp/csf-nft-dryrun}/<timestamp>.<pid>.nft
#     - REAL_NFT overrides the real binary (default /usr/sbin/nft)
# #

REAL=${REAL_NFT:-/usr/sbin/nft}
OUT=${NFT_DRYRUN_DIR:-/var/tmp/csf-nft-dryrun}

if [ "$1" = "-f" ] && [ "$2" = "-" ]; then
    mkdir -p "$OUT" || exit 1
    f="$OUT/$(date +%Y%m%d-%H%M%S).$$.nft"
    cat > "$f"
    "$REAL" -c -f "$f"
    rc=$?
    echo "nft-dryrun: checked $f (exit $rc), NOT applied" >&2
    exit $rc
fi

exec "$REAL" "$@"
