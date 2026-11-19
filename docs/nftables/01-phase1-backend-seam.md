# nftables backend — Phase 1: backend seam

Status: complete. The iptables backend is a behaviour-preserving extraction. (At the end of Phase 1
the nft backend was a skeleton that refused to run; see `02-phase2-translator.md` for what it does now.)

## What changed

New modules (all under `src/ConfigServer/`):

| File | Role |
|---|---|
| `Firewall.pm` | Factory. `ConfigServer::Firewall->new(\%config)` picks a backend from `FIREWALL_BACKEND`. Does not load `Config.pm`, so it is unit-testable without `/etc/csf`. |
| `Firewall/Base.pm` | Interface contract, default process runner (injectable for tests), command lock (`flock`, was duplicated in csf.pl and lfd.pl). |
| `Firewall/IPTables.pm` | The original behaviour: iptables / ip6tables / ipset / `*-restore` / `*-save`. |
| `Firewall/NFT.pm` | Skeleton. `implemented()` is false and every interface method croaks. |

Config:

- `FIREWALL_BACKEND = "iptables"` (default) or `"nft"`, added to `csf.conf` and all six panel variants, `sanity.txt`, `defaults.txt`. A `csf.conf` **without** the option behaves as `iptables`, so upgrades are unaffected.
- `NFT = "/usr/sbin/nft"` binary path.
- `Config.pm` validates the backend and skips every iptables-only probe (version, `--wait`, raw/mangle/nat table detection, ip6tables checks, `DROP_OUT` test chain, FASTSTART binary check) when the backend is not `iptables`. For nft it requires `NFT` to be executable instead of `IPTABLES`.

Wired through the seam in `csf.pl` / `lfd.pl`:

- ipset: `ipsetcreate/restore/swap/add/del/flush` → `set_create/set_load/set_swap/set_add/set_del/set_flush`
- FASTSTART: the four `iptables-restore` blocks → `restore_batch(family, table, \@rules)`; the ipset block → `set_load`
- Persistence: `doinitup`/`doinitdown` → `save/restore/can_save/set_save/set_available`
- Lock: both `iptableslock` subs → `$fw->lock/unlock`
- lfd liveness check (`csfcheck`) → `loaded_cmd()` + `loaded_state()`
- Binary checks in `load_config` follow the backend.

Deliberately **not** moved yet (still iptables-syntax, still behind the guard):
rule generation (`dostart`/`dopacketfilters`/…, ~1,000 call sites via `syscommand` / `iptablescmd`),
`dostop`/`error()` teardown, status/grep/listing output (`dostatus`, `dogrep`, `DisplayUI.pm`),
`csftest.pl`, `os.pl`, `ServerCheck.pm` firewall checks. These are Phases 2, 5 and 6.

Set data keeps the **ipset-restore dialect** (`add -exist cc_us 1.2.3.0/24`) that callers already
build at ~25 sites. The nft backend will parse that same closed grammar in Phase 3, so those
sites do not need to change.

## Safety guard

With `FIREWALL_BACKEND = "nft"`, `csf` (`dostart`, `dostop`, and the `syscommand` seam) and `lfd`
(at startup) print a clear message and exit 1. The guard does **not** call `error()`, because
`error()` flushes the iptables ruleset and writes `/etc/csf/csf.error`; flipping the option on a
live iptables server must not wipe its firewall. Verified: exit 1, zero tool invocations, no
`csf.error`.

## Verification

All of this runs without root and without touching a real firewall.

1. `prove -Isrc tests/Firewall.t`: 12 subtests / 92 assertions pinning the exact argv and stdin of
   every IPTables primitive (including the double space in `iptables-restore  -n` when `--wait`
   is off), the factory, the interface contract, the lock, and the default runner. Mutation-checked.
2. `tests/trace/compare.sh <baseline-src>`: runs `csf.pl` from a baseline tree and the new tree in a
   bubblewrap sandbox with fake firewall tools that record argv + stdin. Requires byte-identical
   traces for: `-sf` with FASTSTART 0/1 and the option absent/`iptables` (316 / 412 trace lines,
   20 restore payloads), `--initdown`, `--initup`. It also checks the nft refusal.
3. `tests/trace/lfd-compare.sh`: runs lfd's extracted `ipset*`/`faststart` subs against both trees
   with healthy and error-reporting tools. Tool traces identical; `logfile()` output identical
   except for the bug fix below.
4. `perl -c` of `csf.pl` and `lfd.pl` under both backend configs; `Config::loadconfig` executed under
   both backends, with the option absent, with a bogus value, and with a missing `nft`.

**Not verified (needs a real kernel):** that the generated rules are accepted by a real iptables.
That is unchanged code, but it has not been exercised here. `Logger.t` fails 36/132 both before and
after this work (pre-existing; not investigated).

## Fixed along the way

- **FASTSTART error reporting named the wrong rule.** The v4-nat, v6 and v6-nat paths all looked
  the failing line up in `@faststart4`. They now index the queue that was actually loaded. This only
  changes the text of an error message.

## Upstream defects found (present at `main` HEAD, not caused by this work)

1. **`ConfigServer/ServerCheck.pm` does not compile**, so neither does `csf.pl`.
   Commit `332a26cde` removed the `sub report {` header; commit `209005481` removed the
   `sub servercheck {` header. I restored both, unchanged from the commits before they were lost
   (marked with comments in the file). Without this, `csf.pl` cannot be loaded at all.
2. **Missing exports.** `ServerCheck.pm`, `Messenger.pm` and `RBLCheck.pm` do
   `use ConfigServer::Sanity qw(sanity)` / `use ConfigServer::GetIPs qw(getips)`, but neither
   module declares an `import`/`@EXPORT_OK` (the v15.10 "removed @EXPORT" refactor). Perl warns
   "Attempt to call undefined import method" and the functions are not imported, so `sanity()` /
   `getips()` calls in those modules will fail at runtime. **Not fixed**; out of scope.

## Interface reference

See the header comment of `src/ConfigServer/Firewall/Base.pm`. Summary:

```
sets      set_create set_load set_add set_del set_swap set_flush set_save set_available
batch     restore_batch(family, table, \@lines)
persist   can_save save restore
liveness  loaded_cmd loaded_state
rules     rule(line, command)        # Phase 2: nft translator entry point
identity  name label implemented
lock      lock unlock
```

## Next: Phase 2

nft translator + atomic apply (`rule()`, `restore_batch()`, teardown by deleting `table ip csf` /
`table ip6 csf`), `dostop`/`error()` made backend-aware, and `loaded_cmd`/`loaded_state` for nft.
