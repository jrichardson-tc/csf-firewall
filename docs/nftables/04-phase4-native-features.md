# nftables backend — Phase 4: features that need native nft constructs

Status: **complete.** All four items are implemented and verified on a real kernel, including real traffic
(AlmaLinux 10.3, kernel 6.12, nft 1.1.5). Two behaviours differ from iptables and are documented below
(PORTFLOOD semantics, the helper chain priority).

| Feature | Option | nft implementation | Fidelity |
|---|---|---|---|
| Connection limit | `CONNLIMIT` | per-rule dynamic set + `ct count over N` | same behaviour |
| Port knocking | `PORTKNOCKING` | timed sets (`-m recent` as sets with a timeout) | same behaviour |
| Port flood | `PORTFLOOD` | per-source token bucket (`limit rate over`) | close, not identical (see below) |
| FTP helper | `USE_FTPHELPER` | `ct helper` object + `ct helper set` + `ct helper "ftp"` | same behaviour |
| `csf --trace` | | `meta nftrace set 1`, watch with `nft monitor trace` | different viewer |
| TARPIT | `DROP`/`DROP_OUT` | none | falls back to DROP with a warning |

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
    set connlimit_7e849c35 { type ipv4_addr; size 1048576; flags dynamic; }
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

`tests/kernel/nft-connlimit-behavior.pl`, run as root on the test box (17 checks, all pass; also on AlmaLinux 9's 5.14 kernel). It builds the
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
- A set holds at most 1,048,576 source addresses (`CONNLIMIT_SIZE`); with the idle cleanup above, only addresses
  with a live connection occupy an entry, so conntrack (`nf_conntrack_max`) is the real bound. **A full set does
  not limit new sources**: the kernel cannot add the source, the rule does not match, and the connection goes on
  to the port's accept (measured with a cap lowered to 1,000, `tests/kernel/nft-load.pl`). iptables connlimit has no
  such cap. The first version used 65,535, which a busy server with a raised `nf_conntrack_max` could reach; the
  cap is now above the kernel's default `nf_conntrack_max`, and above 65,535 the kernel uses its growable hash, so an
  empty set costs nothing (at 65,535 it preallocated about 2 MB per set).
- Load (2026-12-16, `tests/kernel/nft-load.pl`): 15,000 sources x 3 held connections (45,000) all admitted in about
  2 s, every source's 4th refused, a new source still limited, the set drained to 0 one second after the
  connections closed.
- Load on AlmaLinux 9's 5.14 kernel (2026-12-22, 2 CPUs, 1.5 GB, 5,000 sources): the same results, scaled; PORTFLOOD
  let 4.60/s per flooding source through against 4/s, the same figure as on 6.12.

## Recent lists: PORTKNOCKING and PORTFLOOD

xt_recent keeps, per list name, the addresses seen with timestamps. `-m recent` as csf uses it has five forms,
and the backend turns each into a statement on a dynamic set `recent_<list>` with `flags dynamic,timeout`:

| iptables | nft |
|---|---|
| `-m recent --set --name L` | `update @recent_L { ip saddr }` |
| `-m recent --rcheck --seconds S --name L` | `ip saddr @recent_L` |
| `-m recent --update --seconds S --name L` | `ip saddr @recent_L update @recent_L { ip saddr }` |
| `-m recent --name L --remove` | `ip saddr @recent_L delete @recent_L { ip saddr }` |
| `-m recent --update --seconds S --hitcount C --name L` | `update @rhits_L { ip saddr limit rate over R burst C-1 packets }` |

- **The timeout is the `--seconds` the list is checked with.** The element's lifetime is the "seen within S
  seconds" test, so presence is exact. The set is declared with that timeout; every check of one list must agree
  (a second, different `--seconds` is refused when its rule arrives), and a list nothing ever checks is refused at
  render time because it has no timeout.
- **Name is `recent_<name>`**, keyed on `ip saddr` / `ip6 saddr`, in the same table as the rules (v4 and v6 each
  have their own). A list name may contain only word characters.
- **Not supported** (refused with a clear message): `--rdest`, `--mask`, `--rttl`, `--reap`, `--hitcount` with
  anything but `--update`, negation of anything but `--rcheck`, more than one `-m recent` in one rule.

### PORTKNOCKING: exact

csf's knocking rules only use `--set`, `--rcheck --seconds T`, and `--remove`, which are pure presence tests. The
sequence behaves as with iptables: the knocks in order open the port for that source and no other; a wrong order, a
skipped knock or an incomplete sequence does not; the opening expires `T` seconds after the last knock and
`--rcheck` does not refresh it. Verified with real connections (see below).

### PORTFLOOD: close, not identical

`--hitcount` needs a count of hits within a window, which no nft construct provides. The backend uses a
per-source token bucket instead (`update @rhits_L { ip saddr limit rate over R burst C-1 packets }`). Measured on the kernel: with `burst B`,
exactly B packets pass before the first refusal (not rate+burst), and the bucket refills at the configured rate.
So `PORTFLOOD = "22;tcp;5;300"` becomes "4 new connections pass, the 5th is dropped, one more is admitted every
60 s" (`60/hour burst 4`).

| | iptables `recent` | nft token bucket |
|---|---|---|
| first C-1 new connections | pass | pass |
| the C-th within S seconds | dropped | dropped |
| while the attacker keeps going | stays blocked as long as >= C hits fall in the last S seconds (every dropped attempt is recorded too) | admits one connection per S/C seconds (dropped attempts cost nothing) |
| after the attacker stops | unblocked once fewer than C hits remain in the window | bucket refills at C per S seconds; the entry expires S seconds after the source's last new connection |

The average admitted rate is the same (C per S), but a sustained flood is not held to zero as with iptables:
it is held to C/S. That is the nft way of "limiting new connections per time interval", which is what the option
is documented to do. nft only knows second/minute/hour/day/week and whole numbers, so the rate is expressed in the
smallest unit where it is at least 10 (rounding error at most 5%, exact for the usual values: 5 per 300 s = 60/hour,
20 per 10 s = 120/minute). `PORTFLOOD = "x;tcp;1;S"` (one hit) cannot have a bucket (burst must be at least 1): the
match is unconditional, as with iptables where the packet itself is the first hit. `--set` is still emitted as a
list update; it is redundant next to the bucket and costs one set write per new connection.

**`update`, not `add` (fixed 2026-12-16).** The first version wrote the bucket with `add`, which does not refresh the
entry's timeout: the entry expired S seconds after it was created, even while the source kept flooding, and the
source got a full burst again. Under a sustained flood of 10 new connections/s per source against
`PORTFLOOD = "80;tcp;20;5"` (4/s), 1,000 sources each got **7.6/s** through. With `update` the same flood gets
**4.6/s** (138 in 30 s = the burst of 20 plus 4/s), polite sources are never refused, and 20,000 sources at half the
rate lose nothing (`tests/kernel/nft-load.pl`, which also runs the old form as a control).

**Capacity.** The rate and list sets hold at most 65,535 sources (`RECENT_SIZE`; iptables `recent` keeps 100 per
list by default). A source that arrives while the set is full is not limited (measured with a cap lowered to 1,000);
the entries expire S seconds after a source's last new connection.

## FTP helper (USE_FTPHELPER)

```
iptables -t raw -A PREROUTING -p tcp --dport 21 -j CT --helper ftp          (and OUTPUT)
iptables -A INPUT  -m state --state RELATED -m helper --helper ftp -j ACCEPT   (and OUTPUT)
```
becomes a `ct helper csf_ftp { type "ftp" protocol tcp; l3proto ip }` object per table, `ct helper set "csf_ftp"`
and `ct helper "ftp"` as the match.

**The helper assignment does not go in the raw chains.** First implementation, found by the real-traffic test:
with `ct helper set` in a chain at raw priority (-300) the FTP data connection was never admitted, and neither was
anything else, because no expectation is created at all. iptables' CT target works in the raw table because it
attaches its own conntrack template; nft's `ct helper set` needs the conntrack entry itself, which is allocated at
the conntrack hook (-200). Measured: blocked at -300 and -200, admitted from -199 up. The backend therefore sends
`-t raw ... -j CT --helper X` to chains `CT_PREROUTING` / `CT_OUTPUT` at priority -199 and leaves every other raw
rule (notably `TRACE`) in the early raw chains. `iptables -t raw -F/-X` and `-D` reach the CT chains too. The
match `ct state related ct helper "ftp"` works as it reads (checked against `ct state related` alone and
`ct status expected`: all admit, and the helper match is the narrowest).

The module `nf_conntrack_ftp` is loaded on demand by the kernel when the object is created.

## csf --trace

`-j TRACE` already translated (`meta nftrace set 1` in the raw chain). nft does not write traces to the kernel log;
`csf --trace add IP` therefore tells the user to run `nft monitor trace`. `--trace remove` deletes the rule by its
tag. Verified: the traced SYN appears in `nft monitor trace` for our table; after the remove nothing is traced.

### Verified (Phase 4 as a whole)

- `tests/NFT.t` (120 subtests): translation of every form, refusals (about 25 cases), batch/FASTSTART/live
  statements, hit-rate mapping table, helper routing, state filtering, trace. 21 deliberate breakages of the code
  were each caught.
- `tests/trace/compare.sh` (48 checks): the real `csf.pl` with each feature on, one transaction, correct sets,
  buckets and chains; the features are no longer switched off. That "not switched off" check runs in `-s` mode
  and has a control (TARPIT still warns), because config warnings are not printed by the `-sf` the matrix uses; an
  earlier version of the check could not have failed.
- **Real kernel, validation:** `csf -r` run from a private copy on the box with CONNLIMIT, PORTFLOOD,
  PORTKNOCKING, PORTKNOCKING_LOG and USE_FTPHELPER all on produced a 723-line script that the kernel accepts,
  both families.
- **Real kernel, traffic:** `tests/kernel/nft-phase4-behavior.pl`, 25 checks, all pass:
  FTP passive data connection admitted only with the helper (and not without it, and not by connecting to the data
  port directly); PORTFLOOD admits 3 of 8 rapid connections, refills about one per 2.5 s, forgets after the
  window, and does not affect other sources; PORTKNOCKING opens on the right sequence only, per source, expires
  after the timeout, loses its entries on save/restore; `--trace` add and remove.
  Afterwards the box's tables were identical and no process was left.

### NOT verified

- IPv6 behaviour of PORTFLOOD, PORTKNOCKING and the helper with real traffic (the v6 rulesets are generated,
  tested as text and accepted by the kernel; traffic was exercised over IPv4 only. CONNLIMIT v6 was exercised).
- A real FTP client against the real FTP server through csf's full ruleset (the test uses a minimal PASV server).
- Behaviour under NAT (nf_nat_ftp) and with other helpers assigned by the user's own hooks.
- Sustained floods and very many sources against the buckets.
