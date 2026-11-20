# nftables backend — Phase 4: features that need native nft constructs

Status: **in progress.** CONNLIMIT is implemented and verified on a real kernel, including real traffic.
`-m recent` (PORTFLOOD, PORTKNOCKING) and the FTP helper are still to do.

| Feature | Option | State |
|---|---|---|
| Connection limit | `CONNLIMIT` | done, verified on AlmaLinux 10.3 (this page) |
| `-m recent` | `PORTFLOOD`, `PORTKNOCKING` | not yet |
| FTP conntrack helper | `USE_FTPHELPER` | not yet |
| `csf --trace` | | not yet |

## CONNLIMIT

csf emits, per `port;limit` pair and per family:

```
iptables -A INPUT [! -i lo] -p tcp --syn --dport 22 -m connlimit --connlimit-above 8 -j CONNLIMIT
iptables -A CONNLIMIT [-m limit --limit 30/m --limit-burst 5 -j LOG ...]      # CONNLIMIT_LOGGING
iptables -A CONNLIMIT -p tcp -j REJECT --reject-with tcp-reset
```

The nft backend turns the connlimit match into a **dynamic set keyed on the source address**:

```
table ip csf {
    set connlimit_7e849c35 { type ipv4_addr; size 65535; flags dynamic; }
    chain INPUT {
        iifname != "lo" tcp flags & (syn|rst|ack|fin) == (syn) tcp dport 22
            add @connlimit_7e849c35 { ip saddr ct count over 8 } counter jump CONNLIMIT
    }
    ...
```

Design points:

- **One set per rule.** iptables keeps one counter table per rule, so `22;8` and `80;50` do not share a
  count. Each rule therefore gets its own set. The name is `connlimit_` plus a hash of the family, the
  matches in front of the connlimit match, and the limit, so the same rule always maps to the same set
  (live deletes depend on that) and two ports, two limits or the two families never collide.
- **Order is kept.** The counting statement sits after `--syn` and `--dport`, as in the iptables rule, so
  only the traffic the rule selects is counted.
- **IPv6** keys on `ip6 saddr` in a `type ipv6_addr` set, inside `table ip6 csf`.
- **Batch mode** (`csf -r`): the sets are declared before the chains in the same atomic transaction.
  **Live mode**: each connlimit rule is sent with an idempotent `add set` in front of it, in one transaction.
- **No timeout, and none is needed.** `flags dynamic,timeout` is rejected by the kernel together with
  `ct count` (checked on AlmaLinux 10.3: "Operation not supported"). The kernel removes idle counter
  entries by itself: after all connections closed, 0 of 61 entries were left within 3 s.
- **State stays out of saved rulesets.** The counters are connection state. `save()` (used by
  `csf --initdown`) keeps each set's declaration but drops its `elements = { ... }`, and `csf -g` does not
  search them. The kernel prints a loaded set as `elements = { 127.0.0.1 ct count over 2, ... }`, which the
  filter handles. The kernel would also accept the unfiltered listing on restore, so the filter is not
  needed for restore to work: it keeps stale counts from being written to disk.
- **Only what csf emits is supported:** `--connlimit-above N` on the source address. `--connlimit-upto`,
  `--connlimit-mask`, `--connlimit-daddr` and a negated `--connlimit-above` are refused with a clear message.
- `CONNLIMIT` is no longer switched off for nft. Config.pm already set `CONNLIMIT6` from `IPV6`.

### Verified

- `tests/NFT.t` (110 subtests): translation, per-rule/per-family naming, batch render order, FASTSTART
  restore path, live statements, save filtering, `csf -g` exclusion, 6 refusal cases. Eight deliberate
  breakages of the code (shared name, family ignored, missing `add set`, unregistered set, unfiltered save,
  searched counters, wrong key, missing `dynamic`) are all caught.
- `tests/trace/compare.sh`: the real `csf.pl` with `CONNLIMIT=22;5,80;50` and logging produces 4 counter
  sets for 2 ports x 2 families, correct keys and limits, the log + reset chain, one transaction, and the
  iptables backend is still byte-identical to the baseline.
- **Real kernel (AlmaLinux 10.3, kernel 6.12, nft 1.1.5), validation only:** `csf -r` run from a private
  copy with the box's own config (`CONNLIMIT = "22;8"`) produced a 594-line script that the kernel accepts
  (`nft -c`, rc 0), for both families. Probes also showed: a `dynamic` set works with and without `size`,
  `meter` is accepted as a legacy spelling, `dynamic,timeout` is rejected, an undefined set is rejected.
  Nothing was applied; the live tables were unchanged.

### Verified with real traffic (AlmaLinux 10.3, kernel 6.12, nft 1.1.5)

`tests/kernel/nft-connlimit-behavior.pl`, run as root on the test box (16 checks, all pass). It builds the
production rules with the real backend in a scratch table (`csftest_cl`) whose only hooked chain has rules for
`iif lo` and two high test ports, opens real TCP connections over loopback, and deletes the table on exit:

- a limit of N admits N concurrent connections and refuses connection N+1 with a reset (so `over N` means
  "more than N", the iptables meaning of `--connlimit-above N`);
- closing a connection frees its slot: the limit is concurrent, not cumulative;
- the count is per source address (a second source has its own full allowance);
- two rules do not share a counter (port with limit 4 admitted 4 while the other port was full);
- IPv6 behaves the same;
- idle counter entries disappear by themselves (0 left 3 s after everything closed), so the sets cannot fill up
  with dead sources;
- `save()` drops the live counters, `restore()` of the saved text is accepted, and the limit is enforced again
  afterwards.

Afterwards the box's tables were identical to before and no test process was left.

One lesson from writing it: a test server that never closes its side of a connection leaves it half-open, which
conntrack (and therefore connlimit) correctly still counts. The first run of the test showed three "failures"
that were exactly that. Real servers close their sockets; the test now does too.

### Known differences from iptables connlimit

- iptables kept its counters in a per-rule structure in the kernel; here they are visible as sets
  (`nft list sets ip csf`). They are named `connlimit_<hash>` and are excluded from `csf -g` and saved rulesets.
- A set holds at most 65,535 source addresses (`CONNLIMIT_SIZE`); with the idle cleanup above, only addresses
  with a live connection occupy an entry.
- Not exercised: very many simultaneous sources (tens of thousands), and a SYN flood against the counter.
