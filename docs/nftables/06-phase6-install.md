# nftables backend — Phase 6 (local part): installer, service, cPanel coexistence, switching

Status: **complete, verified on the AlmaLinux 10.3 + cPanel test box** (see "Verified on the Alma box" below). The
first part was tested without a real server (trace sandbox with fake tools, unit tests, a temp-dir installer test);
the install, the iptables to nft switch and the checks around it were then run for real.

## What changed

| Area | Change |
|---|---|
| Hosts without iptables | `csf.pl` required `$config{IPTABLES}` / `IP6TABLES` to exist even on the nft backend and stopped with "iptables binary location does not exist". The nft backend now needs only `nft`. Found by running the nft path with no iptables, ip6tables or ipset binaries; the ruleset it then loads is identical |
| Installer | `CSF_BACKEND=nft ./install.sh` sets `FIREWALL_BACKEND = "nft"` in `csf.conf`. All seven installers call `csf_select_backend` (in `global.sh`) right after the `SYSLOG_LOG` / `IPTABLES_LOG` step. It is **only honoured on a new install**: an existing `/etc/csf/csf.conf` means csf may be running with iptables rules loaded, and changing the backend under it would leave those rules next to the nft ones. It refuses an unknown value, and keeps `iptables` (with an error) if `nft` is not installed. A dry run changes nothing |
| `os.pl` | skips the `update-alternatives ... iptables-nft` switch when `CSF_BACKEND=nft`: csf does not call iptables, so the system's alternatives are left alone |
| nft kernel modules | `modprobe` was skipped for nft; it now loads `nf_conntrack_ftp` when `USE_FTPHELPER` is on (a `ct helper` object needs it). Everything else nf_tables loads on demand |
| `csf.service` | `After=network.target nftables.service`, so at boot csf loads after the distribution's nftables service rather than being flushed by it |
| nftables.service warning | on the nft backend `csf -s/-r` warns when `nftables.service` is enabled or active: its stop and reload run `nft flush ruleset`, which removes csf's table (and every other table). lfd puts csf back on its next check |
| `lfd` | the "flushed" log line uses the backend name instead of always saying iptables |
| cPanel SMTP Restrictions | the "incompatible with this firewall" warning (`Config.pm`) and the Server Check line are now iptables-backend only, see below |
| `csf --switch-flush` | new: removes the rules of the backend that is **not** configured, so a backend switch has no moment without a firewall, see below |

## cPanel SMTP Restrictions and `cpanel_smtp_restrict`

csf has always told cPanel admins that WHM's *SMTP Restrictions* (`/var/cpanel/smtpgidonlytweak`) are incompatible
and that `SMTP_BLOCK` must be used instead. That is a consequence of the iptables backend flushing every table. Read
on the test box (cPanel on AlmaLinux 10.3):

- cPanel implements the restriction as its own nft tables `ip` and `ip6` `cpanel_smtp_restrict`: a nat output chain
  that redirects SMTP from users other than root, exim and mailman to the local MTA, and a filter output chain that
  accepts those users. It only adds `accept` and `redirect`, never a `drop`.
- `Cpanel::NFTables::clear_firewall` (`nft flush ruleset`) exists, but nothing outside the base classes calls it.
  `smtpmailgidonly` persists only its own tables into `/etc/sysconfig/nftables.conf` and keeps foreign tables
  already in that file.
- csf's nft backend deletes only its own `csf` tables, and its chains sit in separate tables, so both can be active.
  The redirect (nat, priority -100) happens before csf's filter chain (priority 0), and an `accept` in another table
  never overrides a csf `drop` (checked on the kernel in Phase 5, `tests/kernel/nft-usertable-coexist.pl`).

So on the nft backend both warnings are gone and `SMTP_BLOCK` is optional. They stay for the iptables backend,
where the clash is real (checked with a control in `compare.sh`).

**One interaction to know about (found on the test box):** cPanel's redirect only changes the destination. A packet
from a non-root user to an outside port 25 is redirected to 127.0.0.1, but when it reaches csf's `OUTPUT` hook it
still has the public source address and the original output interface (`OUT=eth0 DST=127.0.0.1` in the csf log).
csf's `SMTP_BLOCK` rules (uid on a non-loopback interface, port 25) therefore reject it, so with `SMTP_BLOCK = "1"`
the user gets "connection refused" instead of being handed to the local MTA. With `SMTP_BLOCK = "0"` the redirect
works with csf loaded, and exim answers. `SMTP_BLOCK = "1"` is the traditional csf behaviour (refuse), so this is a
choice of which of the two you want, not a fault; it is documented here because the "both can be active" statement
above is true but the two do overlap.

Not verified: toggling the option in WHM while csf is running.

## Switching an existing install

`csf -r` on a new backend only replaces that backend's rules; the old backend's rules stay loaded. `csf -f` would
remove only the *configured* backend. `csf --switch-flush` removes the *other* one:

| Configured | `csf --switch-flush` does |
|---|---|
| nft | the iptables flush `csf -f` would run (policies to ACCEPT, `--flush`, `--delete-chain` on filter/nat/raw/mangle, same for ip6tables, `ipset flush` + `ipset destroy` with `LF_IPSET`), the identical 24-command sequence in the trace test |
| iptables | deletes the `ip csf` and `ip6 csf` tables |

It **refuses** (exit 1, nothing removed) unless the configured backend's own rules are loaded, because removing the
other set would otherwise leave the server unprotected.

The `ipset destroy` is what csf has always done on `csf -f`: it removes every ipset on the host, not only csf's.

### Procedure (iptables to nft), designed but not yet run on a host

1. Install this version. The backend stays `iptables`; run `csf -r` and check the firewall as usual.
2. Check what csf would load without loading it: `extras/scripts/nft-dryrun.sh` (Phase 2) validates the ruleset
   with the kernel's own `nft -c`.
3. `systemctl stop lfd`. Keep a second SSH session open. Set `TESTING = "1"`: csf then installs a cron job that runs
   `csf -f` every `TESTING_INTERVAL` minutes. With `nft` configured that deletes the nft table; iptables rules that
   have not been flushed yet are not touched by it, so until step 5 the old rules are the backstop, and after step 5
   the cron job is what restores access if the new rules lock you out.
4. Set `FIREWALL_BACKEND = "nft"`, then `csf -sf`. The nft table is now loaded **and the iptables rules are still
   there**: a packet must pass both, so there is no unprotected moment. Check `csf -l`, `csf -l6`, ssh, web, mail.
5. `csf --switch-flush`. The iptables rules and ipsets are removed.
6. Set `TESTING = "0"`, `csf -r`, `systemctl start lfd`.

Rollback at any point: set `FIREWALL_BACKEND = "iptables"`, `csf -sf`, `csf --switch-flush` (removes the nft tables).

Run on a real cPanel server (AlmaLinux 9, 2026-12-22): two traps not covered above.
- After the dry run in step 2 the backend was set back to `iptables` while `TESTING` was still `1`. The testing cron
  job's next `csf -f` (it flushes the configured backend) then flushed the iptables rules: the server had no rules
  for about 35 minutes, until `TESTING = "0"` and `csf -sf`. Keep `FIREWALL_BACKEND = "nft"` from the moment testing
  mode is on, and turn testing mode off before any rollback. The user guide now says so.
- cPanel's chkservd restarts lfd every 5 minutes; lfd refuses to run with `TESTING = "1"` (it kills its own process
  group, so systemd logs `status=9/KILL`), and each attempt is a chkservd failure, which can send a notification.
- The testing cron job runs on the clock (`*/5`), so its first `csf -f` came 2 seconds after `csf -sf` and removed the
  nft tables before the service checks; those checks had tested the iptables rules alone. Redone right after a :55
  tick, with `nft list tables` before and after the checks.
- Result: the switch then went as designed (`csf -sf` with both sets active, checks, `csf --switch-flush`,
  `TESTING = "0"`, `csf -r`, lfd started) and csf runs on nftables on that server: `ip csf` 16,780 lines (including
  the RFXN blocklist set), `ip6 csf` 195; every `TCP_IN` port checked answers from outside, closed ports stay closed
  from a host not in csf.allow, outbound IPv4/IPv6 and DNS work, lfd runs. The empty iptables-nft tables
  (`ip filter`, ...) are left with accept policies, as on the AlmaLinux 10 box.

## Hosts that run nftables.service

If `nftables.service` is enabled, boot is fine (csf starts after it). `systemctl stop nftables` or
`systemctl reload nftables` runs `nft flush ruleset`, which removes csf's table, cPanel's, and every other table.
lfd notices and runs `csf -sf` on its next check (the same mechanism as for a flushed iptables firewall; the check
runs every 300 seconds, so the host is unprotected for up to five minutes) and csf prints the warning above at every
start. Use `systemctl restart csf` for csf changes.

## Checks

- `tests/trace/compare.sh`: 64 checks, all pass, and the iptables backend is still byte-identical to the baseline.
  New: no iptables/ip6tables/ipset installed (same ruleset; control: the iptables backend still refuses to start
  without iptables; missing `nft` is reported), cPanel SMTP Restrictions (nft quiet, iptables warns), nftables.service
  (enabled, active, neither, and not mentioned on iptables), `--switch-flush` in both directions with both refusals.
- `tests/installer-backend.sh` (17 checks): `csf_select_backend` on a new install, an upgrade (ignored, with a
  note), an invalid value, a dry run, and `nft` missing; every installer calls it after copying `csf.conf`;
  `os.pl` makes two `update-alternatives` calls normally and none for `CSF_BACKEND=nft`.
- Mutation checks: removing the upgrade guard fails the upgrade case; removing the "configured backend must be
  loaded" guard fails both refusal checks.

## Verified on the Alma box (2026-11-24)

Test box: AlmaLinux 10.3, cPanel, kernel 6.12, nft 1.1.5, with the stock CSF 15.00 that was there before.

1. **Uninstall and install.** The stock CSF was a tarball install (no RPM owns `/usr/sbin/csf`), so it was removed
   with its own `/etc/csf/uninstall.sh`, after a backup of its directories and of the iptables, ip6tables, ipset and
   nft state. This branch was then installed with `sh install.sh` (backend `iptables`). A clean install writes
   default config, so the old `csf.conf` and the user entries of `csf.allow`, `csf.deny` and the ignore files were
   merged back in, with the settings that are new in this version taken from the fresh defaults.
2. **iptables backend** started cleanly with the real config (`LF_IPSET`, `SMTP_BLOCK`, IPv6, `CONNLIMIT`): INPUT
   policy DROP, four ipsets, a fresh SSH login worked.
3. **Dry run.** `FIREWALL_BACKEND = "nft"` with `NFT` pointing at `extras/scripts/nft-dryrun.sh`: `csf -r` produced a
   597-line ruleset (`ip csf` and `ip6 csf`, 15 chains each) and the kernel's `nft -c` accepted it. Nothing was
   applied.
4. **Overlap.** `csf -sf` on nft with the iptables rules still loaded: 375 iptables rules and both nft tables active,
   a fresh SSH login, WHM (2087) and Apache (80) still answered, the nft counters showed real packets passing the
   new rules.
5. **`csf --switch-flush`.** iptables and ip6tables back to three ACCEPT policies and nothing else, no ipsets left,
   nft tables and `cpanel_smtp_restrict` untouched, a fresh SSH login worked afterwards.
6. **`TESTING = "0"`, `csf -r`, lfd started.** lfd came up active with a clean startup log. The `TESTING` cron job
   (it lives in `/etc/crontab`, not in `/etc/cron.d`) is removed by `csf -r`. Note that lfd refuses to run while
   `TESTING` is enabled.
7. **Operations on the real kernel:** `csf -d`, `-a`, `-td`, `-g`, `-dr`, `-ar`, `-tr` (entries appear in and
   disappear from the nft sets and chains), `csf -l` and `-l6` headings, and `csftest.pl`: all 14 probes OK.
8. **Server Check** (run with cPanel's perl against the live ruleset): no firewall failures. "csf running",
   "TESTING mode", "SMTP Restrictions" and the ipset/ip6tables advice are absent; what remains is unrelated
   hardening advice. (Run it with `report(0)`: `report(1)` lists the passing checks too.)
9. **Flush recovery.** Both csf tables were deleted, as `systemctl reload nftables` would: lfd noticed on its next
   check, 300 seconds after its previous one, logged `nftables appears to have been flushed - running *csf
   startup*...` and both tables were back. This showed one wart, fixed in `src/lfd.pl`: lfd's "is csf loaded"
   probe (`nft list chain ip csf LOCALINPUT`) prints `Error: No such file or directory` when the table is absent,
   and lfd's generic `syscommand` logged every output starting with `Error:` as `*Error*: csf output: ...`. The
   probe's output is an answer, not an error, so that one command is now exempt. Re-tested: the log shows only the
   two expected lines.
10. **cPanel SMTP Restrictions next to csf** (`cpanel_smtp_restrict` loaded, see the interaction above): loopback
    SMTP works, and the redirect works with csf loaded when `SMTP_BLOCK = "0"`. With csf's tables absent as a
    control it also works.

## Not verified

- The installers other than cPanel's (only `global.sh` logic and the call sites are tested). A fresh install with
  `CSF_BACKEND=nft` was run later, see `07-phase7-tests-docs.md`.
- The web UI in a browser (`UI = "0"` on the box; the strings are plain interpolations and Server Check and
  `csftest.pl` were run through the same code).
- `systemctl reload nftables` itself: the table deletion that it amounts to was tested, not the service.
- `nf_conntrack_ftp` autoload (`USE_FTPHELPER` is off on the box).
- Toggling WHM's SMTP Restrictions while csf runs.
