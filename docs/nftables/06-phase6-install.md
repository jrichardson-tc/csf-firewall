# nftables backend — Phase 6 (local part): installer, service, cPanel coexistence, switching

Status: **local part complete.** Everything below is tested without touching a real server (trace sandbox with
fake tools, unit tests, a temp-dir installer test). **Nothing in this document has been run as a real install or a
real backend switch on a host yet.** That is the second half of Phase 6 and needs an explicit go-ahead, see
"Real install: what is left".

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

Not verified: csf's real ruleset loaded next to `cpanel_smtp_restrict`, and toggling the option in WHM while csf is
running.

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

## Hosts that run nftables.service

If `nftables.service` is enabled, boot is fine (csf starts after it). `systemctl stop nftables` or
`systemctl reload nftables` runs `nft flush ruleset`, which removes csf's table, cPanel's, and every other table.
lfd notices and runs `csf -sf` on its next check (the same mechanism as for a flushed iptables firewall) and csf
prints the warning above at every start. Use `systemctl restart csf` for csf changes.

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

## Not verified

- A real install through any of the installers (only `global.sh` logic and the call sites are tested).
- A real backend switch, including the "both rulesets are active for a moment" step.
- `csf --switch-flush` on a kernel (the flush commands are the unchanged iptables ones, compared by trace).
- csf's real ruleset next to `cpanel_smtp_restrict`; `nftables.service` actually flushing and lfd restoring.
- That `nf_conntrack_ftp` is loaded by `modprobe` before the helper rule on a host where it was not already loaded.

## Real install: what is left

Installing on the test box over the stock CSF 15.00 (imaged by you before). It would be done in this order, each
step with your approval: install this version keeping `iptables`; run the existing checks; then the procedure above
with `TESTING = "1"`; then Server Check, the web UI in a browser and `csftest.pl` from the UI against the real
ruleset.
