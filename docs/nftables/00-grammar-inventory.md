# nftables backend — Phase 0: iptables grammar inventory

Status: draft, produced from a static scan of `src/csf.pl` and `src/lfd.pl`
(731 distinct normalised command shapes, ~1,000 call sites). Re-run the scan
(see "Reproducing") whenever new rules are added.

## 1. How CSF talks to the firewall today

CSF has no rule API. Rules are **iptables command strings** assembled inline and
executed one at a time (or queued for `iptables-restore` when FASTSTART is on).

| Concern | `csf.pl` | `lfd.pl` | Notes |
|---|---|---|---|
| Execute one command | `syscommand` | `syscommand` + `iptablescmd` | Two independent copies. lfd's `iptablescmd` takes an argv array and validates it. |
| Batched apply (FASTSTART) | `faststart` | `faststart` | Queues into `@faststart4/4nat/6/6nat/ipset`, feeds `iptables-restore -n` / `ipset restore`. |
| Command lock | `iptableslock` | `iptableslock` | `flock` on `/var/lib/csf/lock/command.lock`. |
| ipset | `ipsetcreate/restore/add/del` | `ipsetcreate/restore/swap/add/del/flush` | Set names encode chain + family (`chain_X`, `chain_6_X`, `bl_X`, `cc_X`, `*_6`). |
| Status / listing | `dostatus`, `dostatus6`, `dogrep` | — | `-L -n -v --line-numbers` per table. |
| Liveness check | — | `lfd.pl:5317` | `-L LOCALINPUT -n`; if the chain is missing, lfd re-runs `csf -sf`. |
| Persist across reboot | `doinitdown`/`doinitup` | — | `iptables-save` / `iptables-restore`, `IPTABLES_SAVE` config. |
| Capability probes | `ConfigServer/Config.pm`, `csftest.pl`, `ServerCheck.pm`, `os.pl` | | `-L … -t raw/mangle/nat`, module probes, forces `iptables-nft` via update-alternatives. |

Both copies must collapse into one implementation behind the backend seam (Phase 1).

## 2. Rule-string grammar actually emitted

Every command is `IPT[6] [--wait] [-v] [-t TABLE] VERB CHAIN [MATCH…] [-j TARGET [TARGET-OPTS]]`.
`IPT` is `$config{IPTABLES}`, `IPT6` is `$config{IP6TABLES}`; IPv4 and IPv6 are
always emitted as **separate commands**.

### 2.1 Verbs
`-N` new chain · `-A` append · `-I [n]` insert · `-D` delete (by spec) · `-F`/`--flush` ·
`-X`/`--delete-chain` · `--policy` · `-L -n -v --line-numbers` (display only).

### 2.2 Tables
| Table | Uses | Count |
|---|---|---|
| filter (default) | everything | majority |
| `nat` | `csf.redirect`, SMTP_REDIRECT, MASQUERADE/SNAT/DNAT/REDIRECT, DOCKER chain, messenger redirect | 49 |
| `raw` | `CT --helper ftp`, `TRACE` | 20 |
| `mangle` | only flushed/listed, no rules added | 12 |

### 2.3 Matches (`-m X`, counts across csf.pl + lfd.pl)
`limit` 69 · `set` 68 · `multiport` 51 · `owner` 26 · `hl` 16 · `recent` 12 ·
`helper` 10 · `state` 7 · `connlimit` 4 · `conntrack` 3 · `tcp`/`udp` 4 (no-ops) · `frag` 1.

Built-in options: `-p`, `-s/--source`, `-d`, `-i`, `-o` (incl. `! -i lo`),
`--dport`, `--sport`, `--dports`, `--tcp-flags`, `--syn`/`! --syn`,
`--icmp-type`, `--icmpv6-type`.

### 2.4 Targets (`-j X`)
`ACCEPT`, `DROP`, `RETURN`, user-chain jumps, `LOG` (`--log-prefix`, `--log-uid`),
`REJECT --reject-with tcp-reset`, `REDIRECT --to-ports`, `DNAT --to-destination`,
`SNAT --to-source`, `MASQUERADE`, `CT --helper ftp`, `TRACE`.

### 2.5 Fragments held in variables (part of the grammar!)
These are interpolated into rules, so a translator sees them only after expansion:

| Variable | Expands to |
|---|---|
| `$ethdevin/$ethdevout` (+`eth6…`) | `! -i lo` / `-i ETH` / `-o ETH` |
| `$statemodule` | `-m state --state` **or** `-m conntrack --ctstate` (USE_CONNTRACK) |
| `$statemodulenew` | `"$statemodule NEW"` or empty (LF_SPI) |
| `$accept` | `ACCEPT` or `LOGACCEPT` (WATCH_MODE) |
| `$logintarget/$logouttarget` | `LOG --log-prefix` / `LOG --log-uid --log-prefix` |
| `$dropin/$dropout/$pktin/$pktout/$drop` | `DROP`, `REJECT`, or a LOGDROP* chain |
| `$verbose`, `IPTABLESWAIT` | `-v`, `--wait` — dropped for nft |

## 3. iptables → nft mapping

Target layout (decision D1 below): `table ip csf` and `table ip6 csf`.

| iptables | nft (ip table; ip6 analogous) | Notes |
|---|---|---|
| builtin `INPUT/OUTPUT/FORWARD` | base chains `input/output/forward`, `hook …, priority filter` (0), `policy accept` | CSF ends chains with explicit drops; today it also flips `--policy` to DROP in a few LF_SPI cases — reproduce as final `drop` rule. |
| `-t nat PREROUTING/OUTPUT/POSTROUTING` | `type nat` base chains, priorities `dstnat`(-100) / `-100` / `srcnat`(100) | in the same `ip csf` table |
| `-t raw PREROUTING/OUTPUT` | `type filter` base chains at priority `raw` (-300) | |
| `-N X` | `add chain ip csf X` | idempotent in nft (iptables errors) |
| `-A/-I` | `add rule` / `insert rule` | In a batch we model rules in-memory and emit final order (D2) |
| `-j CHAIN` | `jump CHAIN` | translator must know which names are user chains vs builtin targets |
| `-p tcp --dport N` | `tcp dport N` | |
| `-m multiport --dports a,b,c:d` | `tcp dport { a, b, c-d }` | `:`→`-`; protocol from `-p` |
| `-m limit --limit 30/m --limit-burst 5` | `limit rate 30/minute burst 5 packets` | units `s/m/h/d` → `second/minute/hour/day` |
| `-j LOG --log-prefix P` | `log prefix "P"` | prefix strings MUST stay byte-identical: lfd parses them (`*TCP_IN Blocked*`, `*Port Flood*`, …) |
| `--log-uid` | `log prefix "P" flags skuid` | |
| `-m state --state S` / `-m conntrack --ctstate S` | `ct state S` (lowercase) | |
| `-m owner --uid-owner N` / `--gid-owner N` | `meta skuid N` / `meta skgid N` | output/postrouting hooks only |
| `-i lo`, `! -i lo`, `-i eth+` | `iifname "lo"`, `iifname != "lo"`, `iifname "eth*"` | |
| `-s X`, `-d X`, `! -s` | `ip saddr X`, `ip daddr X`, `!=` | v6: `ip6 saddr` |
| `--tcp-flags M C` | `tcp flags & (M) == C` | iptables `ALL` = FIN,SYN,RST,PSH,ACK,URG (not ECE/CWR) |
| `--syn` / `! --syn` | `tcp flags & (fin\|syn\|rst\|ack) == syn` / `!=` | |
| `-p icmp --icmp-type T` | `icmp type T` | |
| `-p icmpv6 --icmpv6-type T` | `icmpv6 type T` | **names differ**: `neighbor-solicitation`→`nd-neighbor-solicit`, `neighbor-advertisement`→`nd-neighbor-advert`, `router-advertisement`→`nd-router-advert`, `redirect`→`nd-redirect`; `echo-*`, `packet-too-big`, `destination-unreachable`, `time-exceeded`, `parameter-problem` unchanged |
| `-m hl --hl-eq 255` | `ip6 hoplimit 255` | |
| `-m frag` | `ip frag-off & 0x1fff != 0` | 1 use |
| `-j REJECT --reject-with tcp-reset` | `reject with tcp reset` | |
| `-j REDIRECT --to-ports P` | `redirect to :P` | |
| `-j DNAT --to-destination H:P` / `SNAT --to-source H` / `MASQUERADE` | `dnat to H:P` / `snat to H` / `masquerade` | |
| `-m set --match-set S src\|dst` | `ip saddr @S` / `ip daddr @S` | needs a declared set; see §4 |
| `-F`, `-X`, `--policy`, flush-all | `delete table ip csf` / `delete table ip6 csf` | **Behaviour change (improvement):** CSF no longer flushes other tools' tables |

## 4. Constructs that do NOT translate mechanically

These need native implementations rather than string rewriting.

1. **ipset → nft sets.** `hash:net` → `type ipv4_addr; flags interval` (v6: `ipv6_addr`),
   `auto-merge` to tolerate overlaps (ipset allowed them), `size` from `LF_IPSET_MAXELEM`.
   Temp bans become `flags timeout` elements. Set rename/swap (`ipsetswap`, used by lfd
   blocklist reload) → build a new set and swap the referencing rule, or flush+add inside one transaction.
   Set names carry v4/v6 as `*_6` already; keep that.
2. **`-m recent`** (PORTFLOOD, port-knocking, `--set/--rcheck/--update --seconds --hitcount --name`) →
   dynamic sets with `timeout`, and `meter`/`limit rate over` for hitcount semantics. Needs per-feature hand translation and tests.
3. **`-m connlimit --connlimit-above N`** → `ct count over N` inside a dynamic set keyed on `ip saddr` (plain `ct count` would be global, not per-source).
4. **FTP conntrack helper** (`-j CT --helper ftp`, `-m helper --helper ftp`) → declare `ct helper` object and `ct helper set` in a raw-priority chain; requires `nf_conntrack_ftp`. Kernel auto-assignment is off by default.
5. **`-j TRACE`** (`csf --trace`) → `meta nftrace set 1`. Traces are delivered via `nft monitor trace`, not the kernel log — user-visible behaviour change in `dotrace`.
6. **Runtime `-D` of a specific rule** (temp allow/deny, redirects, trace removal) → nft deletes by handle. Strategy D3 below.
7. **`-L --line-numbers` output parsing** (UI + `csf -g`): output format differs entirely; every consumer needs reworking, not translating.

## 5. Design decisions (proposed)

- **D1. Two tables, `ip csf` and `ip6 csf`, not `inet`.** CSF already issues parallel v4/v6 commands, so each command maps 1:1 with no `nfproto` prefixes and chain names stay identical in both families. A later optimisation can merge into `inet`.
- **D2. Model, then render.** The backend accumulates an ordered per-chain rule model while CSF "runs" commands, so `-I`/`-A`/`-D` are list operations. `commit` emits one `nft -f` transaction (atomic; `nft -c` first as a dry-run). This also makes golden-file testing trivial.
- **D3. Runtime deletes by rule tag.** Rules added after the initial load carry `comment "csf:<sha1-prefix of canonical spec>"`; delete finds the handle with `nft -a -j list chain` and matches the tag. Where possible (temp bans) replace with set-element ops, which need no handles.
- **D4. Own the table.** Never touch other tables. `csf -f`/stop = `delete table`. Base-chain priority defaults to `filter` (0) and becomes configurable (`NFT_PRIORITY`) for coexistence with firewalld/other tools.
- **D5. Preserve log prefixes and chain names** (`LOCALINPUT`, `DENYIN`, …) so lfd's detection and user-visible output keep working.

## 6. Open risks to verify on AlmaLinux 9 / 10

- EL9 ships kernel 5.14 + nft 1.0.x; EL10 ships a 6.12 kernel with nft 1.1.x. Confirm `ct count` in sets, `meter`, interval sets with `timeout`, and `inet`/`ip` nat on 5.14.
- Whether `ipset` is installable on EL10 (irrelevant to the nft backend, relevant to keeping the iptables backend selectable there).
- Interaction with `nftables.service` (`/etc/sysconfig/nftables.conf` flush on reload) and with firewalld if enabled.
- cPanel: whether any cPanel service installs its own nft/iptables rules, and chain-priority ordering relative to them.

## 7. Reproducing this inventory

```sh
perl docs/nftables/tools/shapes.pl src/csf.pl src/lfd.pl | sort
```
