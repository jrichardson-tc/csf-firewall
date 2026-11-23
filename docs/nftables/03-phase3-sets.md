# nftables backend — Phase 3: native sets (ipset replacement)

Status: complete and verified **without a kernel**. Needs the AlmaLinux run (Stage 5 below) before
`LF_IPSET = "1"` is trusted with the nft backend.

## What it does

With `FIREWALL_BACKEND = "nft"`, `LF_IPSET = "1"` now works and means **native nft sets**. No `ipset`
binary is needed or used. This was the biggest missing piece: without it every denied/allowed address,
country list and blocklist entry became its own rule.

| csf name | nft object |
|---|---|
| `chain_DENY`, `chain_ALLOW`, `chain_GDENY`, `chain_GALLOW`, `chain_ALLOWDYN`, `chain_GDYN` | set of the same name in `table ip csf` |
| `chain_6_*`, `cc_6_*`, `bl_6_*`, `MESSENGER_6` | set of the same name in `table ip6 csf` |
| `cc_XX` (country), `bl_NAME` (blocklist), `MESSENGER` | same |

Every set is `type ipv4_addr` (or `ipv6_addr`) with `flags interval`, the equivalent of `hash:net`:
single addresses, CIDR networks and (new) ranges. Rules refer to them as `ip saddr @chain_DENY` /
`ip6 daddr @cc_6_us`. Sets and chains live in separate namespaces, so names are unchanged.

Callers did not change. csf and lfd still send the ipset-restore dialect
(`add -exist cc_us 1.2.3.0/24`); the backend parses that closed grammar.

### Batch mode (`csf -s/-r`)

Sets are collected in the model, **declared before the chains that use them**, filled with their
elements, and loaded in the *same single atomic `nft -f -`* as the rules. A restart therefore still has
no window without a firewall, and a rejected ruleset still leaves the old one (sets included) running.
`commit()` refuses, before anything is sent, a rule that names a set nobody created.

### Live mode (`csf -d/-a`, lfd)

| Call | nft |
|---|---|
| `set_create` | `add set ip csf NAME { type ipv4_addr; flags interval; }` |
| `set_add` / `set_del` | `add element` / `delete element` |
| `set_flush` | `flush set` |
| `set_load` | creates + one merged `add element` per set, one transaction |
| `set_swap(new, live)` | **one transaction**: `flush set live; add element live {<contents of new>}; delete set new` |

`set_swap` is how lfd refreshes blocklists and country lists. ipset had an atomic `swap`; nftables has
none, so the contents are copied and the source dropped in a single transaction. Packets are matched
against the whole old list or the whole new one, never a mixture.

### Overlaps

nftables rejects overlapping intervals; ipset accepted them (`1.2.3.4` inside `1.2.3.0/24`). So:

- every load merges elements to a canonical, sorted, non-overlapping, non-touching list (IPv4 and IPv6);
- a live `set_add` that the kernel refuses as an overlap rebuilds that set from the union, in one
  transaction (flush + add), so the new address is **always** blocked/allowed. Any other error is
  passed through untouched. The kernel's text was measured on AlmaLinux 10.3 (kernel 6.12, nft 1.1.5):
  `Error: interval overlaps with an existing one`. The match also accepts `File exists` and
  `conflicting intervals` for other kernel/nft versions. (The first version of this code keyed on
  "File exists" only, which was a guess and wrong; found by the kernel test below.)

Consequence to know about: membership is preserved exactly, but after a merge a single entry such as
`1.2.3.4` may no longer exist on its own. `csf -dr 1.2.3.4` then reports "not added" (same text ipset gives
for a missing element) even though `1.2.3.0/24` still covers it. Removing the `/24` removes the whole range.
This only affects overlapping entries in `csf.deny`/`csf.allow`; blocklists and country lists are rebuilt
wholesale on every refresh.

### Persistence

Elements are part of `nft list table`, so `csf --initdown/--initup` already carry them. The separate
`csf.4.ipsets` file is not used with this backend (`set_available` stays false).

### Listings and `csf -g`

- `csf -l` / status listings use `nft -t list table` (terse: **no set elements**; a country list is
  100k+ lines).
- `csf -g <ip>` still shows matching rules, then an `IPSET:` section built from `nft get element`, naming
  the csf setting that fills each set exactly like the iptables path (`Setting: File:/etc/csf/csf.deny`,
  `Country:US`, ...).

## Configuration

- `LF_IPSET` is no longer switched off for nft.
- `LF_IPSET_HASHSIZE` and `LF_IPSET_MAXELEM` have no meaning for nft sets and are ignored (nft sets size
  themselves).
- Everything that was switched off for nft in Phase 3 (`PORTFLOOD`, `PORTKNOCKING`, `CONNLIMIT`, `USE_FTPHELPER`) now works, see `04-phase4-native-features.md`;
  `TARPIT` still falls back to `DROP`.

## Verification done

All without root or a kernel.

- `prove -Isrc tests/NFT.t`: 105 top-level subtests (was 86). New: 6 `-m set` translations and 3 refusals;
  element parse/format (22 cases incl. malformed input and IPv6); merge cases; **a randomised property test**
  (150 lists, fixed seed) proving the merged list has identical membership to the unmerged list for every
  address in a /22, never overlaps or touches, and round-trips through format and parse; batch render
  (set-before-chain order, merge, v6 in `ip6`, dangling set refused, nothing sent before commit); live
  statements; overlap rebuild; swap (incl. empty source, missing source leaves target untouched, v6);
  find; terse listing. Mutation-checked: 7 deliberate breakages, all caught.
- `tests/trace/compare.sh`: 34 checks, all pass. The default nft ruleset golden now shows the sets
  (`chain_DENY`, `chain_ALLOW`, v6 pair) declared first and referenced as `@chain_DENY`; FASTSTART 0 and 1
  still render the same ruleset; `messenger` declares and references `MESSENGER`; `LF_IPSET=0` yields no
  sets; `csf -g` finds an address in a set and names `csf.deny`; lfd's blocklist flow (create, load,
  swap, add, del, flush) produces the expected statements. iptables backend still byte-identical to baseline.
- Scale: 300,000 CIDRs (random, overlapping) parse, merge and render in ~4 s into a 4 MB script that the real
  `nft` parser accepts.

## Verified on a real kernel (AlmaLinux 10.3, kernel 6.12, nft 1.1.5)

Run as root with `tests/kernel/nft-sets-scratch.pl`: the real backend code drives the real `nft` through
an injected runner that renames the table to `csftest_x`, strips every hook, refuses foreign tables and
`ruleset`, and deletes the table on exit. 47 checks, all pass:

- live create/add/del/flush for v4 and v6, incl. membership by `nft get element` inside a CIDR and a range;
- the overlap rebuild (both "new prefix inside an old one" and "new prefix swallows an old one");
- `set_load` with `create_set`, in one transaction;
- swap: target takes the new contents, the temporary set is gone, old elements no longer match;
- `set_find` (v4, v6, miss, second set);
- batch commit with sets declared before chains and rules using `@set`, replaced twice in a row;
- `save()` then delete table then `restore()`: sets, merged elements and rules all come back;
- scale: 100,000 /24 plus 20,000 hosts accepted in one transaction (about 2 s to parse and merge, 3 s to
  render and load).

Root `nft -c` (unlike the unprivileged one) does catch an undefined set, overlapping intervals and a
v4/v6 mismatch (checked with three deliberately bad scripts, which it rejected, and one good script, which it accepted), so it is a usable oracle on a root-capable box.
`csf -r` with the box's real `csf.conf` produced a 576-line script the kernel accepted (`nft -c`).

## NOT verified

1. Behaviour: addresses in `chain_DENY` are dropped, in `chain_ALLOW` accepted, country lists respect
   `CC_DENY`/`CC_ALLOW`, and a blocklist refresh never lets a listed address through (nothing has been
   applied with hooks yet).
2. Memory/time of a real country list on the real kernel (the synthetic 120k-element test passed).
3. lfd driving all of this end to end.

## Staged test plan (adds to the Phase 2 plan)

Do Phase 2 Stages 1 and 2 first. Then:

**Stage 5: sets.** `LF_IPSET = "1"`, `TESTING = "1"`.
```
csf -r
nft list sets ip csf                         # chain_DENY, chain_ALLOW (+ chain_6_* with IPV6)
nft list set ip csf chain_DENY               # your csf.deny entries, merged
csf -d 192.0.2.77 "set test"                 # live add
nft get element ip csf chain_DENY { 192.0.2.77 }
csf -g 192.0.2.77                            # rule section, then IPSET: Set:chain_DENY ... csf.deny
csf -dr 192.0.2.77                           # live delete
csf -d 192.0.2.0/24 ; csf -d 192.0.2.9       # overlap: both must end up blocked, no error
nft list set ip csf chain_DENY               # one 192.0.2.0/24
csf -dr 192.0.2.0/24
```
Country list and blocklist (optional but this is the swap path):
```
CC_DENY = "CN"   (or a small blocklist in /etc/csf/csf.blocklists)
csf -r ; nft list set ip csf cc_cn | head
systemctl restart lfd ; # wait for / force a refresh
nft list set ip csf cc_cn | head             # still populated; `nft list sets` shows no leftover new_* set
```
Persistence: `csf --initdown && csf --initup`, confirm the sets and elements are back.

**Send back:** any `IPSET:`/`nft:` line from `csf` output or `/var/log/lfd.log`, and
`nft list set ip csf chain_DENY` if an overlap step misbehaves.

## Known gaps

- Single elements swallowed by a merge cannot be deleted on their own (see Overlaps).
- UI/`csftest.pl`/`ServerCheck.pm` still speak of ipset in places (Phase 5/6); `os.pl` still requires the
  ipset package for the iptables backend only.
- `set_find` runs one `nft get element` per set; with hundreds of sets `csf -g` is slower than ipset's.
