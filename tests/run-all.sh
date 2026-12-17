#!/bin/bash
# #
#   Runs every test of the firewall backend work from one place.
#
#   usage:   tests/run-all.sh              unit tests, trace comparison, installer test (no root, no kernel needed)
#            tests/run-all.sh --kernel     the above, then the real-kernel tests in tests/kernel (root, test host only)
#            tests/run-all.sh --kernel-only
#
#   Environment
#     BASELINE_COMMIT   commit the iptables backend must stay byte-identical to (default: c0d75db89, the upstream
#                       tree with only the ServerCheck.pm syntax repair). Built with `git archive` into a temp dir.
#     BASELINE_SRC      use this src directory as the baseline instead (skips git)
#     CSF_SCALE_TEST    1 to include tests/kernel/nft-scale.pl (capacity, ten minutes or more; CSF_SCALE, CSF_SAMPLES)
#     CSF_LOAD_TEST     1 to include tests/kernel/nft-load.pl (CONNLIMIT/PORTFLOOD under load in network namespaces,
#                       about four minutes, 45,000 connections; needs python3; CSF_LOAD_SOURCES, CSF_LOAD_ONLY)
#     NFT               nft binary for the kernel tests (default /usr/sbin/nft)
#
#   Exit status: 0 = everything passed, 1 = something failed.
#
#   The kernel tests build the real backend's rules in scratch tables named csftest_*, limit every hooked rule to
#   loopback and a few high test ports, and delete the tables on exit. They still load rules into a live kernel:
#   run them on a test host, not on a server you cannot afford to disturb. They never touch the `csf` tables.
# #
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1
BASELINE_COMMIT=${BASELINE_COMMIT:-c0d75db89}
MODE=unit
case "${1:-}" in
    --kernel) MODE=both ;;
    --kernel-only) MODE=kernel ;;
    "") ;;
    *) sed -n 3,12p "$0"; exit 2 ;;
esac

fail=0
declare -a SUMMARY
step() { # <name> <exit status> [note]
    if [ "$2" = 0 ]; then SUMMARY+=("PASS  $1${3:+  ($3)}"); else SUMMARY+=("FAIL  $1${3:+  ($3)}"); fail=1; fi
}

# #
#   Unit tests
# #
if [ "$MODE" != kernel ]; then
    echo "== unit tests"
    for t in NFT Firewall HookWarning CheckIP; do
        prove -I src "tests/$t.t" > "${TMPDIR:-/tmp}/csf-prove-$t.txt" 2>&1; rc=$?
        tail -1 "${TMPDIR:-/tmp}/csf-prove-$t.txt"
        step "tests/$t.t" $rc
    done

    # Logger.t already fails on the untouched upstream tree. It is run so that a change in the failure count shows.
    prove -I src tests/Logger.t > "${TMPDIR:-/tmp}/csf-prove-Logger.txt" 2>&1
    failed=$(grep -oE 'Failed [0-9]+/[0-9]+' "${TMPDIR:-/tmp}/csf-prove-Logger.txt" | head -1)
    if [ "$failed" = "Failed 36/132" ]; then step "tests/Logger.t" 0 "known upstream failure, unchanged: $failed"
    else step "tests/Logger.t" 1 "expected the known upstream failure 'Failed 36/132', got '${failed:-no failure line}'"; fi

    echo "== trace comparison against the baseline ($BASELINE_COMMIT)"
    if [ -n "${BASELINE_SRC:-}" ]; then
        base=$BASELINE_SRC
    else
        base_dir=$(mktemp -d "${TMPDIR:-/tmp}/csf-baseline.XXXXXX")
        if git -C "$ROOT" archive "$BASELINE_COMMIT" src 2>/dev/null | tar x -C "$base_dir"; then base=$base_dir/src
        else base=; fi
    fi
    if [ -z "$base" ] || [ ! -d "$base" ]; then
        step "trace comparison" 1 "cannot build the baseline from commit $BASELINE_COMMIT (set BASELINE_SRC)"
    else
        bash tests/trace/compare.sh "$base" > "${TMPDIR:-/tmp}/csf-compare.txt" 2>&1; rc=$?
        grep -E "^(ALL EQUIVALENT|DIFFERENCES FOUND)" "${TMPDIR:-/tmp}/csf-compare.txt"
        step "trace comparison" $rc "$(grep -c '  PASS' "${TMPDIR:-/tmp}/csf-compare.txt") checks passed, $(grep -c '  FAIL' "${TMPDIR:-/tmp}/csf-compare.txt") failed; full output: ${TMPDIR:-/tmp}/csf-compare.txt"
    fi

    echo "== installer"
    bash tests/installer-backend.sh > "${TMPDIR:-/tmp}/csf-installer.txt" 2>&1; rc=$?
    tail -1 "${TMPDIR:-/tmp}/csf-installer.txt"
    step "tests/installer-backend.sh" $rc
fi

# #
#   Real kernel
# #
if [ "$MODE" != unit ]; then
    echo "== kernel tests (scratch tables csftest_*, loopback only)"
    NFTBIN=${NFT:-/usr/sbin/nft}
    if [ "$(id -u)" != 0 ]; then
        step "kernel tests" 1 "must run as root"
    elif [ ! -x "$NFTBIN" ]; then
        step "kernel tests" 1 "$NFTBIN not found"
    elif "$NFTBIN" list tables 2>/dev/null | grep -q 'csftest_'; then
        step "kernel tests" 1 "a csftest_* table already exists; remove it first"
    else
        for t in tests/kernel/*.pl; do
            # the capacity test takes ten minutes or more; run it with CSF_SCALE_TEST=1
            case "$t" in *nft-scale.pl) [ "${CSF_SCALE_TEST:-0}" = 1 ] || { echo "   skipped $t (set CSF_SCALE_TEST=1)"; continue; } ;; esac
            case "$t" in *nft-load.pl) [ "${CSF_LOAD_TEST:-0}" = 1 ] || { echo "   skipped $t (set CSF_LOAD_TEST=1)"; continue; } ;; esac
            CSF_LIB="$ROOT/src" perl "$t" > "${TMPDIR:-/tmp}/csf-kernel-$(basename "$t").txt" 2>&1; rc=$?
            summary=$(grep -E '^RESULT|^[0-9]+ checks|checks, [0-9]+ failed|CLEANUP' "${TMPDIR:-/tmp}/csf-kernel-$(basename "$t").txt" | awk '!seen[$0]++' | tr '\n' ' ')
            echo "  $(basename "$t"): ${summary:-exit $rc}"
            step "$t" $rc "${summary}"
        done
        if "$NFTBIN" list tables 2>/dev/null | grep -q 'csftest_'; then step "kernel tests left no scratch tables" 1 "csftest_* still present"
        else step "kernel tests left no scratch tables" 0; fi
    fi
fi

echo
echo "== summary"
printf '  %s\n' "${SUMMARY[@]}"
echo
[ $fail = 0 ] && echo "ALL PASSED" || echo "FAILURES"
exit $fail
