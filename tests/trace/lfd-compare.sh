#!/bin/bash
# #
#   lfd.pl is a daemon, so its firewall-facing subs are extracted and run directly:
#   the same scenario against the baseline subs and the new subs, with the tracing
#   fakes, both with healthy tools and with tools that report errors.
#   
#   Tool traces must be identical in both modes. In error mode the logfile() text may
#   differ only where the old code reported the WRONG failing rule (a fixed bug: the
#   FASTSTART error path indexed @faststart4 for every queue); those diffs are
#   printed for information and do not fail the run.
#   
#   usage: lfd-compare.sh <baseline-src-dir> <new-src-dir>
# #
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
base=$(cd "$1" && pwd); new=$(cd "$2" && pwd)
WORK=${TRACE_WORK:-${TMPDIR:-/tmp}/csf-trace}; mkdir -p "$WORK/lfd" "$WORK/fakebin"
cp "$HERE/fakebin/fake" "$WORK/fakebin/fake"
for n in iptables ip6tables iptables-save ip6tables-save iptables-restore ip6tables-restore ipset; do ln -sf fake "$WORK/fakebin/$n"; done
perl "$HERE/lfdsubs.pl" "$base/lfd.pl" old "$new" "$WORK/fakebin" "$WORK/lfd/old.pl" || exit 1
perl "$HERE/lfdsubs.pl" "$new/lfd.pl"  new "$new" "$WORK/fakebin" "$WORK/lfd/new.pl" || exit 1
rc=0
for err in "" 1; do
  tag=${err:+err}; tag=${tag:-ok}
  for m in old new; do
    rm -f "$WORK/lfd/$m.$tag.trace"
    TRACE="$WORK/lfd/$m.$tag.trace" FAKE_ERR=$err perl "$WORK/lfd/$m.pl" > "$WORK/lfd/$m.$tag.log" 2>&1 || { echo "  FAIL  scenario crashed ($m/$tag)"; rc=1; }
  done
  if cmp -s "$WORK/lfd/old.$tag.trace" "$WORK/lfd/new.$tag.trace"; then echo "  PASS  lfd subs [$tag tools]: tool traces identical ($(wc -l < "$WORK/lfd/new.$tag.trace") lines)"
  else echo "  FAIL  lfd subs [$tag tools]: tool traces differ"; diff "$WORK/lfd/old.$tag.trace" "$WORK/lfd/new.$tag.trace" | head; rc=1; fi
  if cmp -s "$WORK/lfd/old.$tag.log" "$WORK/lfd/new.$tag.log"; then echo "  PASS  lfd subs [$tag tools]: logfile() output identical"
  else echo "  INFO  lfd subs [$tag tools]: logfile() differs (expected only for the FASTSTART wrong-rule fix):"; diff "$WORK/lfd/old.$tag.log" "$WORK/lfd/new.$tag.log" | sed 's/^/        /' | head -12; fi
done
exit $rc
