# nftables backend — Phase 2: translator and atomic apply

Status: complete and verified **without a kernel** (as written at the end of Phase 2; `LF_IPSET` has since landed, see `03-phase3-sets.md`). This is the first phase that produces a
runnable nftables firewall, so it needs a real AlmaLinux run before anything is trusted. A staged,
no-risk test plan is at the bottom.

## What it does

`FIREWALL_BACKEND = "nft"` now works. csf still generates its rules as iptables command strings;
`ConfigServer::Firewall::NFT` translates that closed grammar (see `00-grammar-inventory.md`) and
applies it in two modes.

**Batch mode (`csf -s/-r/-sf`).** `dostart` calls `begin()`, every rule is collected in an in-memory
model, and `commit()` renders the whole `ip csf` / `ip6 csf` table and loads it with **one**
`nft -f -`. The script starts with `add table` + `delete table`, so the old table is replaced inside
the same transaction:

- a restart never has a moment without a firewall (`dostop(1)` skips the teardown for nft);
- a rejected ruleset leaves the previous one running;
- `commit()` happens **before** `csfpost.sh` runs, because those scripts expect csf's chains.

**Live mode (lfd temp bans, blocklist reloads, `csf -d/-td/-tr`, ...).** Each rule is a small
transaction. nft deletes by handle, so every rule carries `comment "c:<10-hex sha1 of the rendered
rule>"` and `-D` finds the handle by that tag. Deleting removes the *first* match, like iptables.

**Layout.** One table per family, matching csf's parallel IPv4/IPv6 command streams:

| iptables | nft chain in `table ip csf` / `table ip6 csf` |
|---|---|
| filter `INPUT/OUTPUT/FORWARD` and user chains | same name (`LOCALINPUT`, `DENYIN`, ...) |
| `-t nat` chains | `NAT_PREROUTING`, `NAT_OUTPUT`, `NAT_POSTROUTING`, `NAT_<user>` |
| `-t raw` chains | `RAW_PREROUTING`, `RAW_OUTPUT` |
| `-t mangle` chains | `MANGLE_*` |

Base chains use priorities `filter 0`, `dstnat/OUTPUT -100`, `srcnat 100`, `raw -300`, `mangle -150`.
nat/raw/mangle base chains are only declared when a rule uses them. csf never touches another
table: `csf -f` deletes only `ip csf` and `ip6 csf`.

## Changes outside the backend

| Area | Change |
|---|---|
| `csf.pl` `syscommand` | After the FASTSTART queue, non-iptables backends get `$fw->rule()`; `nft:` lines are errors. No xtables lock. |
| `csf.pl` `dostart` | `begin()` at the top; `commit()` before csfpost; commit failure goes through `error()`. |
| `csf.pl` `dostop` / `error()` | nft: `teardown()` (skipped on restart). `error()` still fails open, now by removing csf's tables. |
| `csf.pl` `modprobe`, SMTP_BLOCK VPS probe | iptables-only, skipped for nft. |
| `csf.pl` `dogrep` (`csf -g`) | nft reads its own listing; matches the IP directly or via any containing CIDR. |
| `lfd.pl` | Same seam in `iptablescmd` and `syscommand`; argv-form commands keep quoted log prefixes. |
| `DisplayUI.pm` | "Firewall Status" asks the backend, so the UI no longer reports nft as stopped. |
| `Config.pm` | See "Features switched off". nft also sets `IPTABLESWAIT=''`, `WAITLOCK=0`. |
| FASTSTART | `restore_batch` feeds the same model/transaction; `--initdown/--initup` save and restore `nft list table` text. |

## Features switched off for nft (with a warning)

Each is removed from this list in the phase that implements it.

| Option | Why | Phase |
|---|---|---|
| ~~`LF_IPSET`~~ | now supported with native sets, see `03-phase3-sets.md` | done in 3 |
| ~~`PORTFLOOD`, `PORTKNOCKING`~~ | now supported, see `04-phase4-native-features.md` | done in 4 |
| ~~`CONNLIMIT`~~ | now supported with per-rule dynamic sets, see `04-phase4-native-features.md` | done in 4 |
| ~~`USE_FTPHELPER`~~ | now supported, see `04-phase4-native-features.md` | done in 4 |
| `DROP/DROP_OUT = TARPIT` | no nft equivalent; falls back to `DROP` | n/a |

The translator also refuses these constructs with a clear `nft:` message instead of emitting
something wrong.

## Verification done

All without root or a kernel.

- `prove -Isrc tests/NFT.t` — 248 assertions: 65 translation cases (incl. argv form), option-order
  independence of the delete key, 24 refusal cases, batch/live/restore/teardown/save/restore
  behaviour. Mutation-checked.
- Every script the backend renders is parsed by the **real `nft` grammar checker**
  (`nft -c`, which stops at the kernel step when unprivileged). A control proves it detects errors.
- `tests/trace/compare.sh <baseline-src>` (29 checks): iptables backend still byte-identical to
  the baseline; nft `-sf` is exactly one `nft -f -` with no iptables/ipset tool touched; FASTSTART 0
  and 1 render the same ruleset; golden default ruleset (314 lines); stop, `--initdown/--initup`,
  failed-load fail-open; `csf -g`; lfd's translated commands; and a feature matrix (flood, smtp,
  strict DNS/ICMP, no-SPI, docker, messenger, unsupported) each loading as one parsed transaction.
- Reviewed by hand: CSF's real default ruleset translates 1:1 (policies, `LOCALINPUT` hand-off,
  per-port accepts, ICMP rate limit, LOGDROP chains with prefixes unchanged, the INVALID flag rules,
  v6 neighbour discovery names).

## NOT verified (needs AlmaLinux)

`nft -c` unprivileged cannot see kernel-side errors. Specifically unproven:

1. The kernel accepts every rule (type/keyword mismatches, `ip6` nat, `meta nftrace`, `flags skuid`, `reject with ...`).
2. Behaviour: that traffic is actually allowed/blocked as the iptables ruleset would.
3. Coexistence: cPanel services, `nftables.service` (a `flush ruleset` in `/etc/sysconfig/nftables.conf`
   will delete csf's tables on reload), firewalld (csf refuses to start while it is active), docker/podman.
4. lfd's log parsing against nft-generated kernel log lines (formats should match; unconfirmed).
5. `csf --trace`: nft traces go through `nft monitor trace`, not the kernel log (behaviour change).

## Known gaps (later phases)

- Web UI labels still say "iptables"; "Test iptables" (`csftest.pl`), the iptables log viewer text, `ServerCheck.pm` firewall checks (Phase 5/6).
- `os.pl` still forces `iptables-nft` via `update-alternatives`; install/uninstall scripts and systemd unit ordering (Phase 6).
- `csf -l` prints one `nft list table` for the filter listing (nat/raw/mangle are inside it).
- Only `-I` at position 1 is supported live; `-D` by rule number; `-F`/`-X` of a whole non-filter table live.

## Staged test plan for AlmaLinux 9 / 10

Use a VM with console access, `TESTING = "1"` in csf.conf (a cron job flushes csf every 5 minutes if
you lock yourself out), and stop `firewalld`.

**Stage 0: unit tests on the host (no risk)**
```
prove -Isrc tests/NFT.t tests/Firewall.t
```

**Stage 1: dry run against the real kernel (nothing applied)**
```
# csf.conf
FIREWALL_BACKEND = "nft"
NFT = "/usr/local/csf/bin/nft-dryrun.sh"      # copy extras/scripts/nft-dryrun.sh there, chmod +x
systemctl stop lfd; csf -r
```
csf reports success or the kernel's exact complaint, and a copy of each ruleset lands in
`/var/tmp/csf-nft-dryrun/`. **Send me any error text and the saved script.**

**Stage 2: apply for real, keep your session safe**
```
NFT = "/usr/sbin/nft"
csf -r              # one atomic load
nft list table ip csf | head -50
csf -l ; csf -g <your-ip>
```
Confirm SSH/WHM (2087)/web/mail still work, then `csf -f` and confirm `nft list tables` no longer shows `csf`.

**Stage 3: lfd**
```
systemctl start lfd
csf -td 192.0.2.55 300 test         # temp ban appears in `nft list chain ip csf DENYIN`
csf -tr 192.0.2.55                  # and disappears
csf -d 192.0.2.56 ; csf -dr 192.0.2.56
```
Trigger a login failure and confirm lfd blocks it. Check `/var/log/lfd.log` for `nft:` errors.

**Stage 4: reboot and persistence**
Set `TESTING = "0"` only once you trust it. Reboot, confirm csf and lfd come up and the table is loaded.

**What to send back:** `csf -r` output, `nft list ruleset > ruleset.txt`, anything in `lfd.log` starting
`nft:`, and the dry-run files if Stage 1 failed.

## Reproducing the checks

```
prove -Isrc tests/NFT.t tests/Firewall.t
git worktree add /tmp/csf-base main && cp src/ConfigServer/ServerCheck.pm /tmp/csf-base/src/ConfigServer/   # baseline needs the ServerCheck repair
tests/trace/compare.sh /tmp/csf-base/src          # UPDATE_GOLDEN=1 to refresh the golden files after an intended change
```
