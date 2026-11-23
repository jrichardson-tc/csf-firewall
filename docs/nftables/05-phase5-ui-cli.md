# nftables backend — Phase 5: UI and CLI

Status: **complete.** Verified on the AlmaLinux 10.3 + cPanel test box (kernel 6.12, nft 1.1.5) except the browser rendering of the web UI.

The firewall logic did not change in this phase. What changed is everything a person reads or clicks: command
output, labels, the module test, the server check, and a warning for hook scripts that still call iptables.
With `FIREWALL_BACKEND = "iptables"` all of it is as before (the trace comparison against the baseline is still
byte-identical).

`csf -l` / `-l6` / `-g` already worked on nft from Phases 2 and 3 (they read `nft list`); the heading and the
`-g` wording are what is new or checked here.

## What changed

| Where | iptables backend | nft backend |
|---|---|---|
| `csf -l` | `iptables filter/mangle/raw/nat table` | one heading `nftables table ip csf`. The raw, mangle and nat chains are in the same table, prefixed `RAW_`, `MANGLE_`, `NAT_`, and `CT_` for the ftp helper |
| `csf -l6` | `ip6tables ... table` headings | `nftables table ip6 csf` |
| `csf -g` | unchanged | already nft aware (Phase 3), message uses the backend label |
| `csf -sf/-r` restore and save lines | `(restoring iptables)` | `(restoring nftables)`, `(restoring nftables ip6)` |
| `csf -a` / `-d` | `Adding x to csf.allow and iptables ACCEPT...` | `... and nftables ACCEPT...` |
| `csf --trace` | unchanged | message pointing to `nft monitor trace` (Phase 4) |
| `csf.help`, `csf.1.txt` | | wording covers both backends, trace entry explains the difference |
| `csftest.pl` (UI button "Test iptables") | probes iptables modules | probes nft features, see below |
| Web UI | "View iptables Rules / Log", "Test iptables", log headings and callouts | same strings with `nftables`; the status page shows the `ip csf` and `ip6 csf` tables |
| Server Check | `iptables -L INPUT` must not be `policy ACCEPT` | `nft list chain ip csf INPUT` must succeed; the `LF_IPSET` and `IPv6` advice no longer asks for `ipset` / `ip6tables` |
| `csfpre.sh` / `csfpost.sh` | | a warning for each hook script (and each script in `pre.d` / `post.d`) that runs `iptables`, `ip6tables`, `iptables-restore`, `ip6tables-restore` or `ipset`, with the line numbers. Comment lines are ignored |

The log viewer reads the same log prefixes as before (Phase 2 kept them), so `lfd`'s log parsing, `ST_IPTABLES`
and `IPTABLES_LOG` are unchanged; only the headings say "nftables".

## csftest.pl on nftables

With `FIREWALL_BACKEND = "nft"` (read from `/etc/csf/csf.conf`, along with the `NFT` path) the test loads a few
statements per feature into a scratch table named `csftest_<pid>` and deletes it afterwards, even after an
error. It never touches the `csf` table. Rules match only ports 9998/9999, like the iptables version.

| Test | Needed for | If it fails |
|---|---|---|
| nf_tables/filter, log, multiport (anonymous set), reject, ct state, limit | csf itself | FATAL |
| ip6 table | `IPV6` | error |
| interval sets | `LF_IPSET`, `CC_*` | error |
| dynamic timed sets | `PORTFLOOD`, `PORTKNOCKING` | error |
| `ct count` | `CONNLIMIT` | error |
| `meta skuid` | `SMTP_BLOCK`, UID/GID blocking | error |
| nat redirect, nat dnat | `csf.redirect` | error |
| `ct helper` (ftp) | `USE_FTPHELPER` | error |

The result line is the same as for iptables ("csf should function on this server", etc.).

## Hooks: porting csfpre / csfpost

csf deletes and rebuilds its own table on every restart, so rules that a hook adds to it would not survive and
rules in the old iptables-nft tables are not part of csf. The warning therefore names the lines to port rather
than guessing. The usual recipe:

1. Put your rules in a table of your own, e.g. `/etc/csf/my-rules.nft`:
   ```
   table inet myrules {
       chain input {
           type filter hook input priority -10; policy accept;
           tcp dport 8443 ip saddr 203.0.113.0/24 accept
       }
   }
   ```
2. Load it from `csfpost.sh` (or a `post.d` script): `nft -f /etc/csf/my-rules.nft`. Start the script with
   `nft delete table inet myrules 2>/dev/null` if it can run more than once.

csf's chains hook at priority 0 (filter), -100 (nat), -300 (raw) and -199 (`CT_*`). An `accept` in a table of
your own does **not** override a later `drop` in csf's table: every base chain on a hook is evaluated, and any
`drop` ends it. A lower priority number runs first, so use a negative priority to see packets before csf, and
write the `accept`s csf would otherwise drop in `csf.allow` instead where you can.

## Checks

- `tests/trace/compare.sh`: 55 checks, all pass; the iptables backend is still byte-identical to baseline.
  New: hook warning on nft (comment line ignored, `ipset`, absolute-path `ip6tables`), no warning on the iptables
  backend or for the shipped hooks, `-l` / `-l6` headings on both backends.
- `tests/HookWarning.t`: 6 tests (comments, line numbers, lookalikes like `myiptables-wrapper`, `;`, absolute
  paths, `pre.d` / `post.d` scanning, pre does not scan post).
- Mutation check: disabling the hook warning and changing the heading failed exactly the three checks that cover
  them.
- `csftest.pl`: run in a sandbox with `nft -c` as the tool. Every statement reached the kernel step (an
  unprivileged `nft -c` stops there with "Operation not permitted"), so none has a syntax error; the failure
  path and the severity classes show up as designed.
- `csf.pl`, `DisplayUI.pm`, `ServerCheck.pm`, `csftest.pl` compile.

## Verified on the Alma box (2026-11-23)

All with the private copy of the branch in `/root/csftest` (live `/etc/csf` and the stock CSF were not touched);
the live ruleset (`nft -s list ruleset`) and the table list were identical before and after every step.

- `csftest.pl` with `FIREWALL_BACKEND = "nft"`: all 14 probes OK on the real kernel, "csf should function on
  this server". Run twice; no `csftest_*` table left behind.
- Server Check, `csf running check`: with no `csf` table it reports `The nftables table "csf" is not loaded`; with
  a stub `ip csf` table holding an `INPUT` chain the line is gone; table deleted afterwards.
- `csf -l` against the stub table prints the `nftables table ip csf` heading followed by the real
  `nft list table` output.
- `csf -r` (dry run) with `iptables -V` in `csfpre.sh` and `ipset list` in `csfpost.sh`: both warnings appear in
  the real output with the right line numbers; the comment line is ignored. (The hook's own output is also
  reported by csf as a command error, as it is for any hook that prints something, on either backend.)
- `tests/kernel/nft-usertable-coexist.pl`: 18/18. Checks the claims in "Hooks: porting csfpre / csfpost": a user
  `accept` does not override csf's `drop` at a lower or higher priority number, the lower number sees the packets
  first and the higher one never sees them, a user `drop` at a lower number beats csf's `accept`, the recipe can run
  twice without duplicating rules (and a second load without the delete line does duplicate, as a control),
  rebuilding csf's table leaves the user's table alone.
- `csf.pl`, `DisplayUI.pm`, `ServerCheck.pm`, `csftest.pl` compile with cPanel's perl.

## Not verified

- The web UI in a browser (only compiled; the changed strings are plain interpolations and the status page output
  was checked through `csf -l`).
- Server Check against a *real* csf ruleset: only the stub table was used, because loading csf's own table needs
  the install step (Phase 6).
- IPv6 variants of `csf -l6` and the hook warning against a live `ip6 csf` table.
