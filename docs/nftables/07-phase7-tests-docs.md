# nftables backend — Phase 7: tests, documentation, status

Status: **complete for what can be done without more hosts.** This phase adds no firewall logic. It closes a test
gap (IPv6 on a real kernel), puts every test behind one command, and writes the user-facing documentation.

## Documents

| Document | For | Content |
|---|---|---|
| `docs/docs/install/nftables.md` (in the docs site, under Install) | administrators | requirements, new install, switching an existing server and back, what behaves differently, hooks, cPanel, `nftables.service`, troubleshooting, what is untested |
| `docs/nftables/00` … `06` | maintainers | the design (grammar inventory, backend seam, translator, sets, native features, UI/CLI, installer) with the evidence for each phase |
| this file | maintainers | the test matrix and the remaining gaps |

Smaller edits: the `FIREWALL_BACKEND` comment in `csf.conf` (no longer "experimental", says how to switch a running
server), `changelog.txt`, a note in the dependencies, diagnostic-tests and pre/post-script pages, and the README's
"requires iptables" sentence.

## Running the tests

```
tests/run-all.sh                 # no root, no kernel: unit tests, trace comparison, installer test
tests/run-all.sh --kernel        # the same, then the real-kernel tests (root, on a test host)
tests/run-all.sh --kernel-only
```

The baseline for the trace comparison is rebuilt from git (`BASELINE_COMMIT`, default `c0d75db89`: the upstream
tree plus only the `ServerCheck.pm` syntax repair), so a fresh checkout needs nothing else. `tests/Logger.t` fails
36 of 132 subtests on the untouched upstream tree; the runner expects exactly that count so a change shows.

| Layer | What it proves | Size | Needs |
|---|---|---|---|
| `tests/NFT.t`, `Firewall.t`, `HookWarning.t`, `CheckIP.t` | translation of csf's iptables grammar, refusals, batch/live/save/restore, sets, backend selection, hook scanner | 1,489 assertions | perl |
| `tests/trace/compare.sh` | the iptables backend still issues byte-identical tool calls to the baseline; the nft backend loads one parsed transaction; golden default ruleset; installer-visible behaviour (no iptables binaries, cPanel SMTP, `nftables.service`, `--switch-flush`); lfd's firewall-facing subs | 68 checks | bubblewrap |
| `tests/installer-backend.sh` | `csf_select_backend` (new install, upgrade, bad value, dry run, `nft` missing), the seven installers call it, `os.pl` alternatives | 17 checks | sh |
| `tests/kernel/nft-sets-scratch.pl` | set operations on a real kernel | 47 | root, test host |
| `tests/kernel/nft-connlimit-behavior.pl` | `CONNLIMIT` with real connections (IPv4) | 17 | root, test host |
| `tests/kernel/nft-phase4-behavior.pl` | FTP helper, `PORTFLOOD`, `PORTKNOCKING`, `--trace` with real traffic (IPv4) | 25 | root, test host |
| `tests/kernel/nft-ipv6-behavior.pl` (new) | the same four for `table ip6`: EPSV through the helper (with module autoload), `PORTFLOOD`, `PORTKNOCKING`, `CONNLIMIT`, per-source isolation | 23 | root, IPv6 on `lo` |
| `tests/kernel/nft-scale.pl` (new) | capacity: big sets loaded in one transaction, membership against an independent reference, cost of one change as the table grows, `save()`/`restore()`. Slow (10 min at the default 200,000 lines); only in `run-all.sh` with `CSF_SCALE_TEST=1` | 24 | root, test host, 1 GB free |
| `tests/kernel/nft-netns-behavior.pl` (new) | NAT and real FTP in three network namespaces (client, firewall running csf's rules, server): `csf.redirect` REDIRECT/DNAT/SNAT/FORWARD for TCP, UDP and IPv6, `SMTP_REDIRECT`, the real `pure-ftpd` with `curl` and `ftp` clients through the helper (passive, active, IPv6) and through a DNAT. About 90 s. Unloads and reloads `nf_nat_ftp` on the host | 42 | root, `ip`, `pure-ftpd`, `curl`, `ftp` |
| `tests/host/reload-nftables.sh` (new) | the real `nftables.service` and `csf.service` under a real systemd in a podman container with its own network namespace (`--network none`; AlmaLinux 9 and 10 images): `systemctl reload nftables` with the old and the new unit, stop/start, boot order, an empty saved ruleset. Builds an image, installs csf with the generic installer inside the booted container | 30 | root, podman, registry access |
| `tests/host/docker-nft.sh` (new; `ENGINE=docker\|podman`, `DOCKER_FW=iptables\|nftables`, `V6=1`) | a real Docker 29.10 (docker-ce from Docker's repository) or podman 6.1 in a privileged podman container with its own network namespace (`--network none`), AlmaLinux 9 and 10 images; Docker's iptables and nftables firewall backends, IPv6, podman/netavark: a published port and outbound masquerade on docker0 and on a user-defined network, with csf off, `DOCKER=0`, `DOCKER=1`, `DOCKER_DEVICE` as a list, a `csfpost.sh` recipe; unpublished containers stay unreachable; csf and Docker restarting under each other; an open connection across `csf -r`; container to host over the bridge | 39-50 (40 for podman) | root, podman, registry access (Docker's repository) |
| `tests/kernel/nft-load.pl` (new, with `nft-load-traffic.py`) | `CONNLIMIT` and `PORTFLOOD` under load, real traffic between two network namespaces (the client owns 10.80.0.0/15): 15,000 sources x 3 held connections, a 30 s flood from 1,000 sources at 10/s each (with the pre-fix `add` form as a control), 20,000 sources under the rate, full sets (caps lowered to 1,000); host ruleset and conntrack untouched | 25 | root, ip, nft, python3 |
| `tests/host/update-guard.sh` | `csf -u` refuses a package without the nft backend and installs one with it (local download server, installs on the host: test host only, not part of `run-all.sh`) | 9 | root, csf installed |
| `tests/kernel/nft-usertable-coexist.pl` | a user's own table next to csf's: the advice in the hooks section | 18 | root, test host |

Kernel tests use scratch tables named `csftest_*`, limit every rule of a hooked chain to the loopback interface and a
few high ports (the runner in each test refuses a script that does not), never touch the `csf` tables, and delete
what they created on exit. The IPv6 test also adds `fd00:c5f::2` … `::9` as `/128` addresses on `lo` for its run
and removes them. The first five were run on the AlmaLinux 10.3 test box through `tests/run-all.sh --kernel-only`
(129 checks, all pass); the scale and netns tests were run on their own (24 and 42 checks), and the box's live ruleset (`nft -s list ruleset` without counters) and table list were
identical before and after.

## Closed in this phase

- **`DOCKER = "1"` beyond Docker's default setup** (2026-12-16, AlmaLinux 10): Docker 29.10 with its default iptables
  firewall backend plus IPv6 50/50, Docker with its nftables firewall backend (tables `ip`/`ip6 docker-bridges`) plus
  IPv6 50/50, podman 6.1 with netavark (table `inet netavark`, `DOCKER_DEVICE="podman+"`) 40/40. No code change was
  needed: csf's `ct status dnat` accept and the device list cover all three; csf never touches the engines' tables.
- **`CONNLIMIT` and `PORTFLOOD` under load** (`tests/kernel/nft-load.pl`, 25/25 on the test box). `CONNLIMIT`: 45,000
  connections from 15,000 sources admitted in about 2 s, every 4th refused, the set drained 1 s after closing.
  Found and fixed two problems:
  **PORTFLOOD let a sustained flood through at 1.9x the rate**: the bucket was written with `add`, which does not
  refresh the entry's timeout, so every `seconds` a flooding source got a fresh burst (7.6/s through against a 4/s
  limit). Now `update` (4.6/s = burst + rate; the old form runs as a control).
  **A full per-source set does not limit new sources** (measured for both, caps lowered to 1,000): the CONNLIMIT cap
  went from 65,535 to 1,048,576, above the kernel's default `nf_conntrack_max`, which bounds the live sources anyway;
  above 65,535 the kernel uses its growable hash, so the bigger cap costs less memory (65,535 preallocated about 2 MB
  per set). PORTFLOOD/PORTKNOCKING sets stay at 65,535 (iptables `recent` keeps 100) and the limit is documented.
  nft 1.0.9 (AlmaLinux 9) loads both forms.
- **A real reboot of the test box** (AlmaLinux 10.3, cPanel, 2026-12-16), with `csf.service` active and
  `nftables.service` disabled. At shutdown `csf --initdown` saved the rules; at boot `csf --initup` printed
  "(restoring nftables) (restoring nftables ip6)" and consumed the saved files. `ip csf` and `ip6 csf` were identical to
  the snapshot taken before the reboot (466 and 195 lines, `nft -s`, no difference), cPanel's `cpanel_smtp_restrict`
  tables were back, lfd started after csf, SSH and the web UI port answered, unit states unchanged.
- **`DOCKER = "1"` against a real Docker** (29.10, default iptables firewall backend, AlmaLinux 9 and 10 user space, 39/39 each).
  Found and fixed: the csf `FORWARD` chain has `policy drop`, and with nftables Docker's accept rules live in another
  table, so they cannot override it. With `DOCKER=1` containers could reach the outside through the default bridge, but
  **published ports did not answer** and **containers on user-defined networks had no network** (observed before the fix:
  `curl` to the published port timed out). Fix, nft backend only (the iptables rules are unchanged): `FORWARD` also accepts
  `ct status dnat` towards each `DOCKER_DEVICE` (translator: `--ctstate DNAT` becomes `ct status dnat`), and
  `DOCKER_DEVICE` takes a comma separated list with the `+` wildcard (`docker0,br-+`). An invalid device name is warned
  about and dropped. The accept does not open unpublished containers or ports (checked against Docker's own drop).
  Documented: container to host needs `ETH_DEVICE_SKIP`, and csf.deny does not apply to published ports (same as iptables).

- **IPv6 with real traffic** for the FTP helper (EPSV), `PORTFLOOD`, `PORTKNOCKING` and `CONNLIMIT`: 23/23 on the
  kernel. The sets are `ipv6_addr`, a different IPv6 source is unaffected by a flooding one, knock state is
  per source, `save()` drops knock entries and keeps the lists, `restore()` is accepted.
- **`nf_conntrack_ftp` autoload.** With `nf_conntrack_ftp` and `nf_nat_ftp` unloaded (`modprobe -r`), loading the
  helper rules loaded `nf_conntrack_ftp` by itself and the passive data connection was admitted. csf's own
  `modprobe` stays as a precaution.

- **A fresh install with `CSF_BACKEND=nft`** (cPanel installer, AlmaLinux 10.3, 2026-12-03). The running nft install was
  removed with `uninstall.sh` and the branch installed again with `CSF_BACKEND=nft sh install.sh`:
  `csf.conf` got `FIREWALL_BACKEND="nft"`, the `iptables` alternatives link was left alone (set to `auto` beforehand;
  an `update-alternatives --set` would have made it `manual`), and csf started on the pure defaults (`TESTING = "1"`,
  `LF_IPSET = "0"`, `SMTP_BLOCK = "0"`) with only `ip csf` and `ip6 csf` loaded, no iptables rule, no ipset, a new SSH
  login working and `csftest.pl` passing. After restoring the previous settings and list entries, `csf -r` and
  starting lfd produced a ruleset line-for-line identical to the one that was running before the uninstall (649
  lines, counters ignored). `csf.service` has `After=network.target nftables.service`, `csf -d`/`-dr` change the sets,
  Server Check shows no firewall failures, and the web UI answers.

- **The updater could silently undo the backend (found 2026-12-11, fixed).** The test box had `AUTO_UPDATES = "1"` and
  the daily `csf -u` cron job installed the upstream release 16.01 over this fork on Dec 8: `csf`, `lfd` and `csf.conf`
  were replaced (the new `csf.conf` had no `FIREWALL_BACKEND`, so the backend fell back to iptables), upstream csf
  loaded 384 iptables rules and ipsets, and our `ip csf` tables stayed loaded, unmanaged, next to them. Nothing was
  locked out, but a newly allowed IP would have been dropped by the stale table. Fix in `csf.pl`: while the
  backend is not iptables, `csf -u` unpacks the package first and refuses to run its `install.sh` if
  `ConfigServer/Firewall/NFT.pm` is not in it. Verified on the box against the real upstream package (refused: exit 1,
  checksums of `csf`, `lfd`, `version.txt` unchanged, `/usr/src` clean) and with `tests/host/update-guard.sh`
  (local server; refused and accepted cases). The box was then repaired by installing this tree over 16.01 (the
  installer kept the settings and added `FIREWALL_BACKEND = "iptables"`) and repeating the switch (`csf -sf` with
  both rule sets active, then `csf --switch-flush`); `AUTO_UPDATES` is now `"0"` there.
  **Decision for you:** the fork's default download server is still upstream's, so this fork needs its own server or
  `AUTO_UPDATES = "0"` as the shipped default.

- **Capacity (2026-12-11, test box: 4 CPUs, 3.6 GB).** `tests/kernel/nft-scale.pl`, 24/24 at 200,000 and at 500,000
  IPv4 lines (plus IPv6 /48s), in a scratch table; the live ruleset was identical afterwards.

  | Input lines | Ranges after merge | Load (parse + kernel) | Peak nft | Peak perl | Spot lookups vs reference | One add / delete |
  |---|---|---|---|---|---|---|
  | 200,000 | 98,216 | 8.3 s | 201 MB | 277 MB | agree | 0.86 / 0.93 s |
  | 500,000 | not recorded | 19.0 s | 201 MB | 616 MB | agree | 1.5 / 1.6 s |

  Kernel memory cost was small (slab +24 to +26 MB). `save()` takes about 1 s (1.7 to 1.9 MB), `restore()` under 1 s.

  **Finding: with nft 1.1.5 any single-element command (`add element`, `delete element`, `get element`) reads every
  set of the table first, so what one change costs depends on the total number of elements in the table, not on the
  size of the set it touches.** Measured with spaced ranges in one table:

  | Ranges in the table | add | delete | lookup | 100 adds in one command |
  |---|---|---|---|---|
  | 1,000 | 44 ms | 52 ms | 14 ms | 46 ms |
  | 10,000 | 75 ms | 85 ms | 44 ms | 79 ms |
  | 50,000 | 263 ms | 272 ms | 233 ms | 263 ms |
  | 150,000 | 997 ms | 1,003 ms | 967 ms | 998 ms |
  | 400,000 | about 7.5 s | | | same as one |

  Batching removes the cost: a hundred adds in one command cost the same as one. `list set X` stays fast (5 ms).
  For lfd this means a ban, `csf -d`, `csf -dr` and `csf -g` take about a second each once country or blocklist sets
  hold ~150,000 ranges, and seconds beyond that; lookups through `csf -g` do the same. Rule matching in the kernel is
  not affected. Options, none implemented: accept and document (done in the user guide); keep the big static sets in a
  separate table so single changes touch a small one (needs a mark so that allow entries still win); batch the bans
  lfd issues in one pass.

  Test-writing trap, for the record: consecutive /24s merge into one range, so a "100,000 range" sweep built from
  `$n * 256` was one element. The sweep uses spaced ranges and checks that they are separate.

- **NAT and real FTP (2026-12-14), `tests/kernel/nft-netns-behavior.pl`, 42/42 on the test box.** Every nft call is
  `ip netns exec csfns_fw nft ...`, so csf's real `ip csf`/`ip6 csf` tables (default drop, LF_SPI) are loaded in a
  namespace of their own; the host's `nft -s list ruleset` was identical afterwards.
  - `csf.redirect`: `*|8081|*|8082|tcp` (REDIRECT) answers from the target port; the redirect does not bypass INPUT
    (the filter sees the translated port); `-i`/`-d` restrict it; UDP replies come back from the original port;
    Messenger-style IPv6 `multiport` REDIRECT works. `10.77.1.9|8443|10.77.2.2|443|tcp` (DNAT + SNAT + FORWARD)
    reaches the server, which sees the firewall's address; other ports and the host's other address are not forwarded;
    without the FORWARD accept for NEW it is dropped. The whole-address form `ipx|*|ipy|*|tcp` works.
  - `SMTP_REDIRECT` (nat OUTPUT): an unlisted user is redirected to the local MTA, root and a `SMTP_ALLOWUSER` user are
    not.
  - Real FTP: the real `pure-ftpd` (anonymous, private `/var/ftp` bind mount) with `curl` (EPSV, PASV, EPRT, PORT,
    listing) and the system `ftp` (passive and active), 1 MiB compared by md5. With no helper rules the control
    connection works and every data connection (passive and active) is blocked; with csf's helper rules all of them
    work; a direct connection to a passive port is dropped; IPv6 works with and without the helper.
  - FTP behind a DNAT (`10.77.1.9|21|10.77.2.2|21|tcp`): works with the helper and `nf_nat_ftp` for `curl` (EPSV and
    PASV-reply address), and for the `ftp` client in passive and active mode (the 227 and PORT lines are rewritten).
  - **Defect found and fixed: `nf_nat_ftp` was not loaded.** The nft path of `csf.pl` loaded `nf_conntrack_ftp` only,
    and the kernel (6.12) does not bring in `nf_nat_ftp` by itself. Without it, FTP behind a `csf.redirect` DNAT
    connects and logs in, then every data connection goes to the firewall's own address, where nothing listens
    ("connection refused" for passive, "500 I won't open a connection to ..." for active). `csf.pl` now loads both
    modules when `USE_FTPHELPER` is set (the iptables path always did); `tests/trace/compare.sh` has a check for it
    (verified to fail without the line). Plain FTP to the firewall host itself is not affected.
  - Test-writing traps: the system `ftp` client's `passive` command toggles and the client starts in passive mode, so
    the test asks it first; fetching a file proves nothing about the control connection (use `curl -I`); pure-ftpd
    does a reverse DNS lookup per client unless started with `-H`, which a namespace without DNS turns into a timeout.

- **`systemctl reload nftables` (2026-12-14).** Run for real, but not on the test box: its `nftables.service` is
  disabled, and starting it would re-add cPanel's table from `/etc/sysconfig/nftables.conf`. Instead
  `tests/host/reload-nftables.sh` boots the almalinux `9-init` and `10-init` images with systemd, in their own network
  namespace (`podman run --network none`; netavark never touches the host), installs this tree with
  `CSF_BACKEND=nft sh install.sh` (the generic installer; it picks systemd or SysV by looking at PID 1, so it must run in
  the booted container), and uses the distribution's own `nftables.service` (loads a user table from
  `/etc/sysconfig/nftables.conf`). 30/30 on both (nft 1.0.9 / systemd 252 and nft 1.1.5 / systemd 257).
  - Control (the unit as it was): `reload nftables` removes csf's table and nothing puts it back; the user's own table
    is restored by the reload itself, so only csf is lost.
  - **Fix: `csf.service` gets `ReloadPropagatedFrom=nftables.service` and `ExecReload=/usr/sbin/csf -r`.** The reload
    command returns in about 40 ms and csf's tables are back about 0.5 s after it (`systemctl reload` does not wait
    for the propagated reload). IPv6, `csf.deny` entries and the whole rule set return; three reloads in a row work.
    The propagation needs `csf.service` to be active: with csf loaded by hand and the service inactive, nothing is
    propagated (documented). `systemctl stop nftables` is not handled (documented, lfd or `csf -r` restores csf). The
    change applies to the iptables backend as well (on the iptables-nft layer `flush ruleset` removes csf's rules too;
    on legacy iptables it only makes a reload of nftables.service run `csf -r`).
  - **Defect found and fixed: an empty saved ruleset left the server without a firewall.** When csf's table is already
    gone at `systemctl stop|restart csf` (after `systemctl stop nftables`, an `nft flush ruleset`, a crash), `--initdown`
    wrote an empty `/var/lib/csf/csf.4.saved`; the next `--initup` (restart or boot) "restored" it, printed
    `(restoring nftables)`, exited 0 and loaded nothing. Now `--initdown` writes no file (and removes a stale one) when
    there is nothing to save, and `--initup` falls back to a full start when the saved file is empty or nft refuses it,
    saying so. The iptables backend's behaviour is unchanged (trace comparison still identical). Three new trace checks
    (verified to fail on the old code).
  - **Defect found and fixed (upstream, predates this branch): `csf.pl` never loaded `ConfigServer::Packages`**, so a
    missing required binary (`unzip`, `host`, `sendmail`, ... on a minimal image) made csf die with "Undefined subroutine
    &ConfigServer::Packages::getcommand" instead of printing the install hint.
  - Test-writing traps: `systemctl reload` returns before the propagated reload has run (wait for the table, do not
    assume); an empty file under `/etc/systemd/system/` masks a unit; `podman restart` needs a long `-t` for systemd to
    run `ExecStop`.
- **AlmaLinux 9 user space (2026-12-14).** The same container gives AlmaLinux 9 user space (nft 1.0.9, systemd 252, perl
  5.32) on the test box's 6.12 kernel: the five real-kernel suites all pass there (47, 16, 25, 23, 18 checks), the generic
  installer works, and the reload test passes.
- **AlmaLinux 9 kernel 5.14: kernel suites (2026-12-21).** On a real AlmaLinux 9.7 cPanel server (kernel
  5.14.0-611.55.1.el9_7, nft 1.0.9, 2 CPUs, 1.5 GB) `tests/run-all.sh --kernel-only` passes: sets-scratch 47,
  connlimit-behavior 17, phase4 25, ipv6 23, netns 41 (1 skipped: `nf_nat_ftp` was not loaded), usertable-coexist 18.
  The host's ruleset (`nft -s list ruleset`) was identical before and after; no scratch table or namespace was left.
  The first run found one failure, in the test, not in csf: over loopback a refused attempt leaves a `SYN_SENT`
  conntrack entry (loopback confirms the connection on the way out, before `INPUT` refuses it), and on 5.14 that entry
  keeps counting against the limit until it expires (120 s; slot still taken after 1, 2, 3, 5 and 10 s, free after
  125 s); on 6.12 it does not. A client in its own network namespace, as real traffic is, got 2 admitted and 3
  refused, then exactly one more after closing one, with nothing left in conntrack: the refused SYN of a remote client
  is never confirmed. The freed-slot check now uses a fresh source address with no refusals behind it (passes on 5.14
  three times in a row and on 6.12).
- **AlmaLinux 9 kernel 5.14: csf on nftables and the load test (2026-12-22).** csf from this branch runs on the
  nftables backend on that server (installed over csf 14.24 and switched; see `06-phase6-install.md`). The load test
  (`CSF_LOAD_SOURCES=5000 tests/kernel/nft-load.pl`, sized for 1.5 GB) passes 25/25: 15,000 connections from 5,000
  sources admitted in 0.9 s, every source's 4th refused, the set drained to 0 one second after closing; a flood from
  1,000 sources at 10,000 SYNs/s let 4.60/s per source through against the 4/s limit (identical to the 6.12 box;
  the pre-fix `add` form: 7.57/s), a polite source was never refused; 20,000 sources under the rate (34,760 SYNs/s,
  short of the 40,000 asked on 2 CPUs) had 0 drops; full sets behave as documented. Memory available went from
  872 MB to 649 MB with all connections held. The host's conntrack and ruleset were untouched; the server's services
  stayed up.
- **AlmaLinux 9 kernel 5.14: Docker, podman and boot order (2026-12-22).** On the same server, with podman 5.8 installed
  for the tests (the server's pinned AlmaLinux mirror was down, so it came from repo.almalinux.org), the host tests with the
  `almalinux/9-init` image pass: `reload-nftables.sh` 33/33 (reload with the old and new unit, stop/start, boot
  order), `docker-nft.sh` with Docker 29.10 and its iptables firewall backend 40/40, its nftables firewall backend
  40/40, over IPv6 50/50, and podman 5.8 with netavark 40/40. Each container, volume and built image was removed;
  the host's ruleset (`nft -s`) was unchanged and its services stayed up. On cPanel, `/tmp` and `/var/tmp` are one
  1.4 GB loop device (securetmp), too small for podman to commit the Docker image: the Docker runs need `TMPDIR` on
  a bigger disk.
- **AlmaLinux 9 kernel 5.14: inbound IPv6 from outside (2026-12-22).** From another server (CentOS 7, its own csf on
  iptables) to the AlmaLinux 9 server's IPv6 address: 25, 80, 443, 587, 993 and 995 (in `TCP6_IN`) connect, exim
  answers on 25; 22, 873 and 2703 (not in `TCP6_IN`) time out, and the server logs each as `*TCP6IN Blocked*`. 2087
  is in `TCP6_IN` and was refused at once: the firewall let it through and cPanel's cpsrvd listens on IPv4 only. MariaDB
  listens on `[::]:3306` and the ip6 table has no accept for it (3306 itself could not be tried: the client's own csf
  does not allow it out).

## Still open

- **The other five installers** (CWP, CyberPanel, DirectAdmin, InterWorx, Vesta) will not be run: no way to test them here. They call the same
  `csf_select_backend`, covered by `tests/installer-backend.sh`; only the cPanel and the generic installer have been run for real.
- **The web UI beyond the pages checked by hand.** It was opened in a browser on the test box and worked; there is
  no automated browser test.
- **`DOCKER = "1"`** with Docker Swarm, podman over IPv6, libvirt, Kubernetes (not run).
- **Block lists and Docker's published ports: decided, unchanged for now (2026-12-17).** `csf.deny` and temporary
  bans (`csf -td`, lfd's blocks) are checked in `DENYIN`/`DENYOUT`, reached only from `INPUT`/`OUTPUT`. Traffic to a
  published port is DNATed before routing and takes `FORWARD`, so a banned address still reaches the container (seen
  with the nft backend in `tests/host/docker-nft.sh`; the iptables backend has the same jumps, not run). Decision:
  keep this behavior, the same as csf on iptables; it is documented in the Docker section of `install/nftables.md`.
  If it is revisited, the change considered was, nft backend: send `ct status dnat` traffic in `FORWARD` through
  `DENYIN` as well. Caveat: port-specific deny entries (`tcp|in|d=8080|s=...`) would see the container's port, not
  the published one; whole-address bans would work.
- **Boot window: decided, network first (2026-12-16).** On the reboot, eth0 came up at 21:25:52.331 and csf's rules
  were loaded at 53.636, so the host was reachable without csf's rules for about 1.3 s; csf.service was ordered only
  `After=network.target` and in fact started before eth0 had its address. Decision: csf starts once the network is
  up, for a reliable full start (a start without a saved ruleset resolves hostnames in csf.allow and looks up
  ETH_DEVICE), and the window is accepted. csf.service and lfd.service now have `Wants=` and
  `After=network-online.target`. Not done: loading csf before the network.
- **Decisions held by the maintainer:** the download server / `AUTO_UPDATES` default stay as they are (the branch goes
  to a pull request); rebasing onto upstream 16.01 is on hold.
- **NAT beyond what is above:** `csf.redirect` is IPv4 only (as in csf); a `DNAT` with `ETH_DEVICE` set and replies leaving through the other interface was not tested.
- **Scale beyond the load test:** millions of sources, line-rate floods, IPv6 at scale (`tests/kernel/nft-load.pl`
  covers 45,000 connections / 15,000 sources and floods from 20,000 sources at 40,000 SYNs/s, IPv4).
- Upstream defects that are not ours and were left alone: `tests/Logger.t` (36 failures), `Sanity.pm` and
  `GetIPs.pm` export nothing although `ServerCheck`, `Messenger` and `RBLCheck` import from them.
