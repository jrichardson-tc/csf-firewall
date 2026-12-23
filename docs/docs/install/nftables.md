---
title: Install › nftables Backend
tags:
    - install
    - nftables
    - iptables
    - migrate
---

# nftables Backend

CSF can drive the firewall with either **iptables** or **nftables**. This page explains what the nftables backend is, how to use it on a new install, how to move an existing server from iptables to nftables (and back), and what behaves differently.

<br />

## :aetherx-axj-bell:{ .icon-tldr } Summary

- The backend is chosen with one setting in `/etc/csf/csf.conf`: `FIREWALL_BACKEND = "iptables"` (the default) or `FIREWALL_BACKEND = "nft"`.
- With `nft`, CSF loads its rules into its own tables, `ip csf` and `ip6 csf`, in one atomic step. It deletes and rebuilds only those two tables and never touches tables created by other software (cPanel, Docker, your own).
- Only the `nft` binary is needed. `iptables`, `ip6tables` and `ipset` are not used.
- `csf.allow`, `csf.deny`, `csf.redirect`, the blocklists and every other CSF file keep their format. Country blocks and blocklists use native nftables sets, so `LF_IPSET` needs no extra software.
- A new install can choose the backend with `CSF_BACKEND=nft sh install.sh`.
- An existing install is switched in four commands without a moment where the server has no firewall (see [Switching an existing server](#switching-an-existing-server)).
- Your own `csfpre.sh` / `csfpost.sh` hooks that call `iptables` or `ipset` must be rewritten for nftables. CSF warns about every such line.
- Tested on AlmaLinux 10.3 with cPanel (kernel 6.12, nft 1.1.5) and on a live AlmaLinux 9.7 cPanel server (kernel 5.14, nft 1.0.9).

<br />

---

<br />

## Requirements

- Linux with nftables support in the kernel and the `nft` command (`nftables` package). On a cPanel server this is already the case.
- Root access.
- `firewalld` must not be running. CSF refuses to start while it is, with either backend.

Check what you have:

```shell
nft --version
nft list tables
```

The settings that point CSF at the tool are in `csf.conf`:

```shell title="/etc/csf/csf.conf"
FIREWALL_BACKEND = "iptables"
NFT = "/usr/sbin/nft"
```

<br />

---

<br />

## New install

Pick the backend when you run the installer. It is written into the freshly copied `csf.conf`:

```shell
CSF_BACKEND=nft sh install.sh
```

- Accepted values are `nft` and `iptables`. Anything else is rejected and `iptables` is kept.
- If `nft` is not installed, the installer reports an error and keeps `iptables`.
- On a distribution where the installer would normally switch the `iptables` command to its nft variant (`update-alternatives`), that step is skipped for `nft`, because CSF no longer calls `iptables`.
- `CSF_BACKEND` is **ignored on an upgrade** (when `/etc/csf/csf.conf` already exists). An existing install may be running with iptables rules loaded, and changing the backend underneath it would leave those rules in place next to the new ones. Use the steps below.

As usual, set `TESTING = "0"` in `csf.conf` and restart when you are happy: `csf -ra`.

<br />

---

<br />

## Switching an existing server

The new rules and the old rules can be loaded at the same time. A packet must pass both, so the server is never unprotected, and `csf --switch-flush` then removes the old ones.

1. Make a copy of your configuration:
   ```shell
   cp -a /etc/csf /root/csf-backup
   ```
2. Keep a second SSH session open. Stop lfd and turn on testing mode, which makes a cron job run `csf -f` every few minutes so a mistake cannot lock you out for long:
   ```shell
   systemctl stop lfd
   sed -i 's/^TESTING = .*/TESTING = "1"/' /etc/csf/csf.conf
   ```
3. Optional: check what CSF would load, using the kernel's own checker, without applying anything. Copy `extras/scripts/nft-dryrun.sh` from the CSF source to `/root/`, make it executable, point `NFT` at it, run `csf -r`, then point `NFT` back. The ruleset that CSF generated is saved in `/var/tmp/csf-nft-dryrun/`:
   ```shell
   chmod +x /root/nft-dryrun.sh
   sed -i 's#^NFT = .*#NFT = "/root/nft-dryrun.sh"#' /etc/csf/csf.conf
   sed -i 's/^FIREWALL_BACKEND = .*/FIREWALL_BACKEND = "nft"/' /etc/csf/csf.conf
   csf -r
   sed -i 's#^NFT = .*#NFT = "/usr/sbin/nft"#' /etc/csf/csf.conf
   ```
4. Switch and load. Both rule sets are now active:
   ```shell
   sed -i 's/^FIREWALL_BACKEND = .*/FIREWALL_BACKEND = "nft"/' /etc/csf/csf.conf
   csf -sf
   csf -l      # nftables table ip csf
   csf -l6     # nftables table ip6 csf
   ```
   Check SSH, web, mail and anything else you depend on from a **new** connection.
5. Remove the old rules. This refuses to run, and removes nothing, unless the nftables rules are loaded:
   ```shell
   csf --switch-flush
   ```
6. Turn testing mode off and start lfd:
   ```shell
   sed -i 's/^TESTING = .*/TESTING = "0"/' /etc/csf/csf.conf
   csf -r
   systemctl start lfd
   ```

!!! warning "While testing mode is on"

    Testing mode's cron job runs `csf -f` every `TESTING_INTERVAL` minutes, and `csf -f` flushes the **configured** backend. Once `FIREWALL_BACKEND` is `nft`, that only removes the nftables tables while the iptables rules are still there, so the server stays protected until step 5. Do not set `FIREWALL_BACKEND` back to `iptables` while testing mode is on (for example after the dry run in step 3): the next cron run then flushes the iptables rules and leaves the server open until CSF is restarted. If you need to go back, turn testing mode off first. After step 5, go straight on to step 6.

    The cron job runs on the clock (every 5 minutes by default: :00, :05, ...), not 5 minutes after `csf -sf`. Its first run can come seconds after step 4 and remove the new rules, so what you then check is the old rules alone. Run `nft list tables` right before and after your checks: `ip csf` and `ip6 csf` must be listed. Starting step 4 just after a :00 or :05 mark leaves the most time.

    On cPanel, the service monitor (chkservd) restarts lfd every few minutes, and lfd refuses to run while testing mode is on. Each attempt is logged as a failure and may send a "service failed" notification. Turn off lfd monitoring in **WHM » Service Manager** during the switch, or keep steps 2 to 6 short.

!!! note "ipset"

    `csf --switch-flush` runs the same commands as `csf -f` did on iptables, including `ipset destroy` when `LF_IPSET` is on. That removes every ipset on the host, not only CSF's, exactly as `csf -f` has always done.

### Going back to iptables

At any point:

```shell
sed -i 's/^FIREWALL_BACKEND = .*/FIREWALL_BACKEND = "iptables"/' /etc/csf/csf.conf
csf -sf
csf --switch-flush     # deletes the ip csf and ip6 csf tables
```

<br />

---

<br />

## What is different

Everything you configure in `csf.conf`, `csf.allow`, `csf.deny`, `csf.redirect`, `csf.blocklists` and the other files works as before. The differences are in how the rules look and in a few options that cannot be translated exactly.

### Where the rules are

| | iptables | nftables |
|---|---|---|
| Rules | the `filter`, `nat`, `raw` and `mangle` tables | `ip csf` and `ip6 csf` (the nat, raw and mangle chains are in the same table, prefixed `NAT_`, `RAW_`, `MANGLE_`, and `CT_` for the FTP helper) |
| `csf -f` | flushes every iptables rule | delete only the two `csf` tables |
| Other software's rules | removed on every CSF restart | untouched |
| `csf -l` / `-l6` | per-table listings | the `csf` table of each family |
| `csf -v` | last line `Firewall: iptables (rules loaded)` | last line `Firewall: nftables (rules loaded)`, or `(rules not loaded)` |
| Sets (country, blocklists, allow/deny sets) | `ipset` | native nftables sets in the same table |
| Log prefixes and chain names | | unchanged, so lfd and your log tools see the same lines |

### Options that behave differently

| Option | With nftables |
|---|---|
| `PORTFLOOD` | A per-source token bucket instead of a hit count. The average admitted rate is the same, but a sustained flood is held to `count/seconds` rather than blocked entirely (measured: a source flooding at 10/s against `80;tcp;20;5` gets 4.6/s through; other sources are unaffected). Up to 65,535 sources are tracked per port; a source that arrives when that many are tracked is not limited. Details: `docs/nftables/04-phase4-native-features.md` |
| `PORTKNOCKING` | Behaves the same: right order opens the port for that source, wrong order or an incomplete sequence does not, and the opening expires after the timeout. Knock state is not saved across a restart |
| `CONNLIMIT` | Behaves the same, also at scale (tested with 15,000 sources holding 45,000 connections). The counters are visible as sets named `connlimit_<hash>`; one set holds up to 1,048,576 sources, more than the kernel's conntrack table holds by default (a source beyond a full set would not be limited) |
| `USE_FTPHELPER` | Works through a `ct helper` object. CSF loads `nf_conntrack_ftp` and `nf_nat_ftp` itself. Passive and active FTP were tested with `curl`, the system `ftp` client and pure-ftpd, also through a `csf.redirect` DNAT and over IPv6 |
| `DROP` / `DROP_OUT = "TARPIT"` | There is no nftables equivalent. CSF warns and uses `DROP` |
| `csf --trace` | Not written to the kernel log. CSF tells you to use `nft monitor trace` |
| `SMTP_BLOCK` | Works. On cPanel see [SMTP Restrictions](#cpanel-and-smtp-restrictions) |
| `LF_IPSET` | Works with native sets; no `ipset` package needed |
| `DOCKER` | Works, with one addition for nftables and a list in `DOCKER_DEVICE`. Tested against Docker 29.10 on AlmaLinux 9 and 10. See [Docker](#docker) |

### Docker

With iptables, Docker puts its accept rules into the same `FORWARD` chain as CSF, so they work once Docker has been restarted after CSF. With nftables the two are in different tables, and a rule in Docker's table cannot override the `drop` at the end of CSF's `FORWARD` chain. Without `DOCKER = "1"`, containers have no network and published ports do not answer.

Set `DOCKER = "1"`. CSF then accepts, in its `FORWARD` chain:

- traffic from and to the devices in `DOCKER_DEVICE`, as before;
- connections that Docker has DNATed to a container (`ct status dnat` towards those devices), which is what a published port (`-p 8080:80`) is. Docker's own rules still decide what is published: an unpublished container, or an unpublished port of a published container, stays unreachable from outside.

`DOCKER_DEVICE` can list several devices, separated by commas, and accepts the `+` wildcard. The default `docker0` covers Docker's default bridge only. Containers on a **user-defined network** (every `docker compose` project, `docker network create`) use `br-<id>` bridges, so set

```
DOCKER_DEVICE = "docker0,br-+"
```

or those containers cannot reach the network and their published ports do not answer. A bridge with another name can be opened from `/etc/csf/csfpost.sh`, which runs after CSF has loaded its rules (tested):

```
#!/bin/bash
nft add rule ip csf FORWARD iifname "mybridge0" accept
nft add rule ip csf FORWARD oifname "mybridge0" ct state related,established accept
nft add rule ip csf FORWARD oifname "mybridge0" ct status dnat accept
```

What was tested (`tests/host/docker-nft.sh`, a real Docker 29.10 or podman 6.1 in a podman container with its own network namespace): Docker with its default iptables firewall backend (AlmaLinux 9 and 10), Docker with its nftables firewall backend (`"firewall-backend": "nftables"` in `daemon.json`), both also over IPv6 (`"ipv6": true` with `DOCKER_NETWORK6` set to Docker's `fixed-cidr-v6`), and podman with netavark (AlmaLinux 10):

- Docker's or netavark's tables are not touched when CSF restarts, stops or starts, and a restart of CSF does not cut a connection that is already open to a published port. Docker (or podman's containers) can be restarted in any order relative to CSF.
- With `DOCKER = "0"` containers and published ports are blocked (the reason for the setting). With `DOCKER = "1"` and the default device the default bridge works and a user-defined network does not; with `docker0,br-+` both work, over IPv4 and IPv6.
- A container reaching a service on the host over the bridge address is blocked by CSF's `INPUT` policy. Add the bridge to `ETH_DEVICE_SKIP` (for example `"docker0"`) if containers must reach host services.
- Addresses in `csf.deny` are applied to `INPUT`, not to forwarded traffic, so they do not stop a connection to a published port. The iptables backend behaves the same. Restrict a published port with Docker's `DOCKER-USER` chain (iptables backend only) or bind it to a local address (`-p 127.0.0.1:8080:80`).

**podman** (rootful, with bridge networks) works the same way: set `DOCKER = "1"` and `DOCKER_DEVICE = "podman+"`, which covers `podman0` (the default network) and `podman1`, `podman2`, ... (networks made with `podman network create`). Rootless podman (user-mode networking: pasta or slirp4netns) does not route through the host's `FORWARD` chain, so it should need nothing; not tested. Its published ports are ordinary listening sockets on the host and need to be open in `TCP_IN`.

Not tested: Docker Swarm, podman over IPv6, and other software that forwards traffic (libvirt, Kubernetes). They have the same issue in principle: CSF's `FORWARD` chain drops what it does not accept, so open their bridges the same way.

### Hooks: `csfpre.sh`, `csfpost.sh`, `pre.d`, `post.d`

CSF deletes and rebuilds its own tables on every restart, so rules that a hook adds to them would not survive, and an `iptables` command in a hook no longer touches anything CSF owns. When you run `csf -r`, CSF warns about each script that runs `iptables`, `ip6tables`, `iptables-restore`, `ip6tables-restore` or `ipset`, with the line numbers.

Port them like this:

1. Put your rules in a table of your own:
   ```shell title="/etc/csf/my-rules.nft"
   table inet myrules {
       chain input {
           type filter hook input priority -10; policy accept;
           tcp dport 8443 ip saddr 203.0.113.0/24 accept
       }
   }
   ```
2. Load it from `csfpost.sh` (or a `post.d` script). Delete the table first so the script can run more than once:
   ```shell
   nft delete table inet myrules 2>/dev/null
   nft -f /etc/csf/my-rules.nft
   ```

An `accept` in your own table does **not** override a `drop` in CSF's table: every base chain on a hook is evaluated, and any `drop` ends it. A lower priority number runs first. To let an address through, put it in `csf.allow`.

### cPanel and SMTP Restrictions

With iptables, CSF has always told cPanel administrators to turn off *WHM › Security Center › SMTP Restrictions* and use `SMTP_BLOCK` instead, because CSF flushed every table including cPanel's. On the nftables backend that clash does not exist: cPanel's own `cpanel_smtp_restrict` tables are left alone, so CSF no longer shows that warning or the Server Check line.

One overlap to know about. cPanel's restriction redirects a non-root user's connection to port 25 to the local mail server. That connection still has the server's public address and its original network interface when it reaches CSF, so `SMTP_BLOCK = "1"` rejects it ("connection refused") before the redirect can deliver it. With `SMTP_BLOCK = "0"` the redirect works as cPanel intends. Choose whichever behaviour you want.

### nftables.service

If the `nftables` service is enabled on your server, `systemctl stop nftables` and `systemctl reload nftables` run `nft flush ruleset`, which removes **all** tables, CSF's included. CSF starts after that service at boot, so boot is fine, and prints a warning at every start when the service is enabled or active.

- **`systemctl reload nftables`** is handled. `csf.service` is reloaded together with `nftables.service` and runs `csf -r` right after it, so CSF's tables are back about half a second after the reload command returns (measured: 0.5 s on AlmaLinux 9 and 10; the time grows with the size of your rule set, as `csf -r` does). This needs `csf.service` to be active, which it is after a normal boot (`systemctl is-active csf`). If you started CSF by hand without the service, the reload is not propagated.
- **`systemctl stop nftables`** is not handled: the tables stay gone until you run `csf -r`, or until lfd notices on its next check (every 300 seconds), so the server is open for up to five minutes. Use `systemctl restart csf` to apply CSF changes, and do not stop `nftables.service` on a server that runs CSF.
- **At boot** `csf.service` starts once the network is online (`After=network-online.target`), and lfd after it. Between the network coming up and CSF loading its saved rules the server is reachable without them, for about a second (1.3 s measured on a cPanel test box).
- Restarting `csf.service` while the table is already gone (after such a stop) starts CSF in full. Older builds saved an empty rule set at that moment and restored nothing at the next start or reboot, leaving the server without a firewall.

<br />

---

<br />

## Large lists and performance

Loading is fast and memory is modest: 200,000 blocklist or country lines (about 98,000 ranges after merging) load in about 8 seconds, 500,000 lines in about 19 seconds, with a peak of about 200 MB for nft and 280 to 620 MB for the Perl process while it parses. Kernel memory grows by about 25 MB. Matching packets against the sets is not slower.

What does get slower is **changing one entry while the table is large**. With nftables 1.1.5, every single-element command reads all the sets of the table first, so one ban, `csf -d`, `csf -dr` or `csf -g` costs time in proportion to the total number of elements in the table:

| Ranges in the table | One change |
|---|---|
| 10,000 | about 0.08 s |
| 50,000 | about 0.3 s |
| 150,000 | about 1 s |
| 400,000 | about 7.5 s |

Changes made together in one command cost the same as one. If lfd blocks many addresses while you load large country or blocklist sets, expect each block to take about a second, and keep the lists you load to what you need (`CC_DENY`, `CC_ALLOW_FILTER`, `/etc/csf/csf.blocklists`). `csf -r` and a restart load everything at once and are not affected. `tests/kernel/nft-scale.pl` measures this on your own host.

<br />

---

<br />

## Updates

`csf -u` and `AUTO_UPDATES = "1"` (a daily cron job) download CSF from the configured download server and install it over the running copy. A package that does not contain the nftables backend would replace `csf` and `lfd` with code that only knows iptables: the `ip csf` and `ip6 csf` tables would stay loaded but nothing would manage them any more, while a second firewall starts next to them. A host in that state can drop an IP you have just allowed, because the stale table has never heard of it.

So while `FIREWALL_BACKEND = "nft"`, `csf -u` unpacks the download, and **refuses to install it if it has no nftables backend**: it exits with status 1, says why, removes the download and changes nothing.

!!! warning "Use your own download server, or switch auto-update off"

    The default download server is the upstream project's, and its packages do not contain the nftables backend. With `AUTO_UPDATES = "1"` the refusal happens every day and the host never updates. Set `AUTO_UPDATES = "0"` and update from your own packages, or point `/etc/csf/downloadservers` at a server that provides a build with the backend. On an **iptables** backend host nothing is checked: the update installs whatever the server offers, which replaces this fork with the upstream one.

<br />

---

<br />

## Troubleshooting

| Symptom | What to check |
|---|---|
| *The nftables table "csf" is not loaded* in Server Check | `nft list table ip csf`. If it is missing run `csf -sf` and read the output; also check whether something ran `nft flush ruleset` |
| `csf -sf` reports an `nft:` error | The first line names the failing rule. Run the dry-run wrapper (`extras/scripts/nft-dryrun.sh`) to have the kernel check the whole ruleset without applying it |
| `The path to nft is either not set or incorrect` | Set `NFT` in `csf.conf` (`command -v nft`) |
| Rules from your hook are gone | Hooks must use `nft`, see the Hooks section above |
| lfd logs `nftables appears to have been flushed` | Something removed the table: see [nftables.service](#nftablesservice). lfd has restored it |
| `csftest.pl` (the **Test nftables** button) reports an error for a feature | The result lists which CSF option needs each feature. A fatal one means CSF cannot work on this kernel |
| You are locked out | Testing mode (`TESTING = "1"`) flushes CSF every few minutes; or from the console run `csf -f` |

What to send when you ask for help: `csf -v`, `nft --version`, `uname -r`, the output of `nft list tables`, and the CSF `-sf` output.

<br />

---

<br />

## Not tested yet

Be aware of what has not been exercised on a real server:

- **AlmaLinux 9 on its own kernel** (5.14): CSF runs on the nftables backend on a live AlmaLinux 9.7 cPanel server, and the real-kernel test suites and the load test pass there. Docker and the boot order were tested with AlmaLinux 9 user space (nft 1.0.9, systemd 252) in a container on a 6.12 kernel, not yet on 5.14 itself. Inbound IPv6 on that server was not checked from outside.
- The installers for cPanel's siblings (CWP, CyberPanel, DirectAdmin, InterWorx, Vesta): the backend option is wired into all of them and unit-tested, but only the cPanel and the generic installer have been run for real.
- `DOCKER = "1"` with Docker Swarm, podman over IPv6, libvirt or Kubernetes (Docker with either firewall backend, Docker over IPv6 and podman were tested, see [Docker](#docker)).
- `CONNLIMIT` and `PORTFLOOD` at the scale of a real attack on a big server: tested with 45,000 connections from 15,000 sources and floods from up to 20,000 sources at 40,000 SYNs/s in a namespace on a 4-CPU test box, IPv4 only. Not tested: millions of sources, line-rate floods, IPv6 at that scale.
