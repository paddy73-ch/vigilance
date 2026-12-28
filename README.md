# Vigilance

Self-hosted security and patch monitoring for a Proxmox VE homelab.

Vigilance takes the inventory of a Proxmox node over its API, reads the installed packages of every
running LXC container (through the Proxmox host with `pct exec`, or by SSH), of the VMs you switch on and,
optionally, of the Proxmox host itself. It matches them against security advisories and shows per host
what to update, remove or tidy up. It can run the fixes itself, with a simulated preview and a snapshot
first, and notify you of new findings via Gotify.

The web UI is in German; this README and the code are in English.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/overview-dark.png">
  <img src="docs/images/overview-light.png" alt="Übersicht: 149 offene Befunde lassen sich jetzt beheben, davon 93 kritisch oder hoch; Hosts mit Ampelfarben" width="100%">
</picture>

<sub>Screenshots from a demo copy of a homelab: names and addresses changed, findings real.</sub>

## Features

- **Inventory** of nodes, LXC containers and VMs via the Proxmox VE API, including stopped ones. Guests
  deleted in Proxmox disappear on the next scan. Windows and Home Assistant OS VMs are recognised and
  marked as not scannable.
- **Package scan** through the Proxmox host (`pct exec`, no key or IP needed in the containers) or by SSH,
  several hosts at a time: dpkg, apk and rpm packages; optionally Docker images, systemd services and
  custom checks (`config.yaml`, `discovery:`).
- **Advisory sources**: OSV.dev (Debian, Ubuntu, Alpine, Go modules), GitHub Security Advisories, the
  Tailscale security bulletins; optionally NVD, the Debian and the Ubuntu security trackers. Each source
  can be switched on and off in the UI. NVD only knows upstream versions, so its matches on Debian,
  Ubuntu and Alpine packages count as "not affected" while OSV is on (the distributions backport fixes
  without changing the upstream version); NVD is used for the router firmware and software without
  distribution data.
- **Real threat ranking**: open findings ranked by evidence of attacks (CISA KEV), the predicted
  chance of exploitation (FIRST EPSS), severity and whether a running process uses the package or
  listens on a port. Workarounds are shown where an advisory has a section for them.
- **Version comparison** by the rules of each ecosystem (dpkg, SemVer, Docker tags).
- **Per host what to do**: update commands for fixes that are in the host's package sources, removal of
  old packages left over from a release upgrade (with a read-only removal check), kernel packages in
  containers, headers of kernels that are gone, compilers you no longer need (Vigilance asks), packages
  from vendor repositories. Kernel CVEs on hosts that only have kernel headers count as not affected.
- **Actions**: run the suggested commands or a full upgrade from the UI, on one host or on all
  containers and VMs, with an `apt-get -s` preview, a snapshot of each container or VM first, parallel
  runs and a log.
- **Exceptions** per host or everywhere, with a reason and an optional expiry. Advisories for the same
  CVE (e.g. `DEBIAN-CVE-…` and `DSA-…`) count as one vulnerability.
- **Schedule**: scan and advisory sync every N hours or at fixed times of day (set on an analogue clock),
  the sync optionally right after each scan.
- **Gotify notifications** for new findings, single or as a digest.
- **Web UI**: Jinja2 + Alpine.js, own CSS, no external resources (strict Content-Security-Policy),
  light/dark, usable on a phone.
- **Docker Compose** deployment with PostgreSQL 16.

## Architecture

```
┌──────────────────┐ API, SSH ┌──────────────────┐  HTTPS  ┌──────────────────┐
│ Proxmox VE node  │◀─────────│    Vigilance     │────────▶│ Advisory sources │
│ (vigilance-scan) │          │    (FastAPI)     │         │ OSV, GHSA,       │
└────────┬─────────┘          └───┬─────────┬────┘         │ Tailscale, (NVD, │
         │ pct exec               │ SSH     │              │ Debian, Ubuntu)  │
┌────────▼─────────┐   ┌──────────▼───────┐ │              └──────────────────┘
│ LXC containers   │   │ VMs (and         │ ▼
│                  │   │ containers, ssh) │ ┌──────────────────┐ ┌──────────────┐
└──────────────────┘   └──────────────────┘ │   PostgreSQL     │ │    Gotify    │
                                            └──────────────────┘ └──────────────┘
```

## Quick start

### 1. Clone and configure

```bash
git clone https://github.com/paddy73-ch/vigilance.git
cd vigilance
cp .env.example .env
# edit .env: at least VIGILANCE_PROXMOX_URL, _TOKEN_ID, _TOKEN_SECRET
```

### 2. Proxmox API token

On the Proxmox host as root:

```bash
pveum role add VigilanceRole -privs "VM.Audit,VM.GuestAgent.Audit,VM.Snapshot,Sys.Audit,VM.Config.Network"
pveum user add vigilance@pam
pveum acl modify / -role VigilanceRole -user vigilance@pam
pveum user token add vigilance@pam vigilance --privsep 1
pveum acl modify / -role VigilanceRole -token 'vigilance@pam!vigilance'
```

Put the token ID (`vigilance@pam!vigilance`) and the secret into `.env`. What the rights are for:

- `VM.Audit`: list containers and VMs with their configuration (required).
- `VM.GuestAgent.Audit` (Proxmox VE 9): read-only calls to the QEMU guest agent, for the IPs of VMs and to
  recognise Home Assistant OS. Optional.
- `VM.Snapshot`: a snapshot right before "Vorschläge umsetzen" and the other actions change a container
  or VM (switch "Vorher Snapshot anlegen" in the dialog, on by default). Vigilance keeps one snapshot
  `vigilance-JJJJMMTT-HHMMSS` per guest, deletes its older ones and never touches others; it cannot roll
  back. Without the right the snapshot fails and the host is left unchanged, unless the switch is off.
  Containers with bind mounts or mount points on storage without snapshot support cannot be snapshotted;
  the preview says so and Vigilance makes a vzdump backup of them instead (next point).
- `VM.Backup` and `Datastore.AllocateSpace`: that vzdump backup, on the storage set under Verwaltung ›
  Einstellungen (empty = the default in `/etc/vzdump.conf`; mode and compression always come from there).
  Vigilance passes `remove=0`, so no existing backup is pruned, and it deletes none itself. Optional;
  without them such hosts fail with "Sicherung fehlgeschlagen" and stay unchanged, unless the snapshot
  switch is off. Add them with
  `pveum role modify VigilanceRole -privs "VM.Backup,Datastore.AllocateSpace" -append 1`.
- `VM.PowerMgmt`: "Vorschläge umsetzen" and "Vollständiges Upgrade" on a **stopped** container (only with
  access "Über den Proxmox-Host (pct)"): Vigilance starts it, applies the updates, scans while it runs and
  shuts it down again (clean shutdown, stopped after 120 s). A container that only runs now and then stays
  up to date that way. Optional; without it such a run fails with "Start fehlgeschlagen" and nothing changes.
  VMs are never started.
- `Sys.Audit`: read the firewall of the Proxmox host and the datacenter switch for the threat page
  (guest firewalls need only `VM.Audit`). Optional; without it the node's firewall shows "nicht lesbar".
- `VM.Config.Network`: "Einschränken…" on the threat page writes firewall rules for a guest (see Threat
  ranking). Optional; note that it also allows changing the guests' other network settings.
- `SDN.Use` on `/sdn/zones/localnetwork/<bridge>` (e.g. `vmbr0`): only needed if Vigilance should also set
  `firewall=1` on a container's network card; without it, set that flag in Proxmox yourself.

### 3. Start

```bash
cd docker
docker compose up -d --build
docker compose logs -f vigilance
curl http://localhost:8000/api/health
```

On the first start the container creates `/app/data/config.yaml` from
`config/config.yaml.example` and an ed25519 SSH key pair for this installation in `/app/data/ssh/`
(a Docker volume). Nothing secret is stored in the image or the repository.

### 4. Let Vigilance into the containers

There are two ways, set per node in Verwaltung › Einstellungen › Proxmox und SSH ("Zugang zu den
Containern") or with `container_access: pct | ssh` on the node in `config.yaml`; the UI wins.

**Through the Proxmox host (`pct`, default).** Vigilance logs in to the host as the unprivileged user
`vigilance-scan` and runs `sudo pct exec <id> -- …`. The containers need no key, no sshd and no known
IP. Up to `discovery.ssh.parallel_jobs` hosts (UI: "Parallele SSH-Verbindungen", default 10) are read at
the same time, at most 8 containers per node over one SSH connection (sshd allows 10 sessions per
connection by default). Each `pct exec` takes about half a
second to start. On the Proxmox host:

```bash
useradd --system --create-home --home-dir /var/lib/vigilance-scan --shell /bin/sh vigilance-scan
passwd -l vigilance-scan
install -d -m 700 -o vigilance-scan -g vigilance-scan /var/lib/vigilance-scan/.ssh
PUB='ssh-ed25519 AAAA… vigilance@…'        # from: vigilance ssh-key-show
echo "from=\"<Vigilance-IP>\",restrict $PUB" > /var/lib/vigilance-scan/.ssh/authorized_keys
chown vigilance-scan: /var/lib/vigilance-scan/.ssh/authorized_keys
chmod 600 /var/lib/vigilance-scan/.ssh/authorized_keys
echo 'vigilance-scan ALL=(root) NOPASSWD: /usr/sbin/pct exec [0-9]* -- *' > /tmp/vp
visudo -cf /tmp/vp && install -o root -g root -m 0440 /tmp/vp /etc/sudoers.d/vigilance-pct && rm /tmp/vp
```

The rule allows `pct exec` and nothing else of `pct` (no `stop`, `destroy`, `set`, …). It makes Vigilance
root in every container of the node, which is what the key in each container gives it with SSH too. In an
unprivileged container, root is an unprivileged user on the host; in a privileged one it is much closer
to root on the host. Without the rule each container shows "sudo-Regel für pct exec fehlt".

**Directly by SSH (`ssh`).** Vigilance connects to every container's IP as root with its own key.
Installations from before 0.18.0 keep this way until it is switched. Show the public key and put it into
`/root/.ssh/authorized_keys` of each running container, for example with the script in this repository
(run it on the Proxmox host):

```bash
docker compose exec -u vigilance vigilance vigilance ssh-key-show
sh scripts/distribute-ssh-key.sh 'ssh-ed25519 AAAA… vigilance@…'
```

Host keys are checked against `/app/data/ssh/known_hosts`, and unknown hosts are refused
(`discovery.ssh.strict_host_key_checking: true` in `config.yaml`). Add the containers' host keys once:

```bash
docker compose exec -u vigilance vigilance \
  sh -c 'ssh-keyscan -t ed25519 192.0.2.101 192.0.2.102 >> /app/data/ssh/known_hosts'
```

Setting the option to `false` accepts and stores unknown host keys on first contact instead, which is
simpler but does not detect a changed host.

### 5. Enable changes

Reading needs no login. Every change (exceptions, settings, actions) needs an API token:

```bash
docker compose exec -u vigilance vigilance vigilance token-rotate
```

The token is shown once; enter it in the UI with "Bearbeiten" in the header.

**Sign in with an OpenID Connect provider (optional).** Instead of typing the token, "Bearbeiten" can
offer "Mit Pocket ID anmelden" (any OIDC provider works). Create a confidential client in the provider
with the callback URL `<VIGILANCE_PUBLIC_URL>/auth/oidc/callback`, let only the people who may change things
sign in, and set `VIGILANCE_OIDC_ISSUER`, `VIGILANCE_OIDC_CLIENT_ID`, `VIGILANCE_OIDC_CLIENT_SECRET`,
`VIGILANCE_OIDC_REQUIRED_GROUPS` (the group that may change things, e.g. `vigilance`; `*` lets every
person the client admits in), `VIGILANCE_PUBLIC_URL` and a long random `VIGILANCE_SECRET_KEY` (it signs the session cookie; OIDC stays off
while it has its default value). Whoever is in that group may change things, like the token holder. The session
lasts 12 hours. The API token keeps working, so you are never locked out if the provider is down. If the
server cannot reach the provider under its public address, set `VIGILANCE_OIDC_INTERNAL_URL`.

### 6. Put it behind HTTPS

Open http://localhost:8000/ to try it. For regular use put Vigilance behind a reverse proxy with TLS
and allow access to port 8000 only from that proxy: anyone who reaches the UI can read all hosts,
packages and vulnerabilities, and the API token must not travel in clear text. If the proxy
authenticates users and sets `Remote-User`, list its address in `VIGILANCE_TRUSTED_PROXIES`; that
header is ignored from any other address.

### 7. Gotify (optional)

In Gotify create an application for Vigilance. Enter the server address and the app token in the UI
under Verwaltung › Einstellungen › Benachrichtigungen (stored in the database, takes precedence over
`.env`; the token is never shown again), or set `VIGILANCE_GOTIFY_URL` and `VIGILANCE_GOTIFY_TOKEN`
in `.env`. Set `VIGILANCE_PUBLIC_URL` to get a link to the host in each message.

## Configuration

### Environment variables (`.env`)

| Variable | Description | Default |
|---|---|---|
| `VIGILANCE_DATABASE_URL` | Database URL | set in `.env.example` for the compose setup |
| `VIGILANCE_CONFIG_PATH` | Path of `config.yaml` | `/app/data/config.yaml` |
| `VIGILANCE_PROXMOX_URL` | Proxmox API URL, e.g. `https://192.0.2.49:8006` | – |
| `VIGILANCE_PROXMOX_TOKEN_ID` | Proxmox API token ID | – |
| `VIGILANCE_PROXMOX_TOKEN_SECRET` | Proxmox API token secret | – |
| `VIGILANCE_PROXMOX_VERIFY_TLS` | Verify the Proxmox TLS certificate | `true` |
| `VIGILANCE_API_TOKEN` | Write token until one is created with `token-rotate` | – |
| `VIGILANCE_TRUSTED_PROXIES` | IPs/CIDRs whose `Remote-User` header is trusted | – |
| `VIGILANCE_REMOTE_USER_HEADER` | Name of that header | `Remote-User` |
| `VIGILANCE_AUTH_MODE` | `proxy` (header + token); `builtin` is not implemented, see OIDC sign-in above | `proxy` |
| `VIGILANCE_PUBLIC_URL` | Address of the UI as a browser sees it, for links in notifications and the OIDC callback | – |
| `VIGILANCE_SECRET_KEY` | Signs the sign-in session cookie; set a long random value to use OIDC | `change-me-in-production` |
| `VIGILANCE_OIDC_ISSUER` | Address of the OIDC provider as a browser sees it, e.g. `https://id.example.ch` | – |
| `VIGILANCE_OIDC_CLIENT_ID` / `VIGILANCE_OIDC_CLIENT_SECRET` | Client of Vigilance in the provider | – |
| `VIGILANCE_OIDC_INTERNAL_URL` | Address the server uses to reach the provider, if different | – |
| `VIGILANCE_OIDC_REQUIRED_GROUPS` | Required to switch OIDC on. Comma separated; one of these groups is needed (scope `groups`), `*` = everyone the client admits | – |
| `VIGILANCE_OIDC_SCOPES` | Requested scopes | `openid profile email groups` |
| `VIGILANCE_OIDC_NAME` | Name on the sign-in button | `Pocket ID` |
| `VIGILANCE_TRIVY_ENABLED` | Scan the Docker images that run on a host with Trivy. Off by default: when on, Vigilance starts `ghcr.io/aquasecurity/trivy` (pinned to 0.69.3 by digest, see GHSA-69fq-xp46-6x23) through `docker run` on each host with running containers (read-only access to the Docker socket, vulnerability database in the volume `vigilance-trivy-cache`, downloaded on the first run), at most once per 24 h per host. Results show on the host page; they are not part of the finding lists or notifications. | `false` |
| `VIGILANCE_TRIVY_HOSTS` | Only these hosts are scanned by Trivy (names as shown in Vigilance, comma separated). Empty = every Docker host. Use it to try Trivy on one host first. | – |
| `VIGILANCE_GOTIFY_URL` | Gotify server URL | – |
| `VIGILANCE_GOTIFY_TOKEN` | Gotify application token | – |
| `VIGILANCE_GOTIFY_MIN_SEVERITY` | Lowest severity that is notified | `HIGH` |
| `VIGILANCE_GOTIFY_DIGEST_MODE` | One digest instead of single messages | `false` |
| `VIGILANCE_CVE_SYNC_INTERVAL_HOURS` | Advisory sync interval | `6` |
| `VIGILANCE_SCAN_INTERVAL_HOURS` | Scan interval | `24` |
| `VIGILANCE_NVD_API_KEY` | NVD API key (only if NVD is switched on). Without one NVD allows 5 requests per 30 s; Vigilance then waits 6 s between requests and a full NVD pass takes about a quarter of an hour (it runs after all other sources). A key that NVD rejects is dropped for the run. The key can also be set under Verwaltung › Quellen; that one is checked against NVD once, stored in the database, never shown again and wins over this variable. | – |
| `VIGILANCE_GITHUB_TOKEN` | GitHub token for GHSA (higher rate limit) | – |
| `VIGILANCE_SSH_TIMEOUT` | SSH timeout in seconds | `30` |
| `VIGILANCE_SSH_PARALLEL_JOBS` | Hosts scanned at the same time (via `pct`: at most 8 per node) | `10` |
| `VIGILANCE_LOG_LEVEL` | Log level | `INFO` |

Gotify settings and source switches saved in the UI take precedence over these values. The clock next
to "Scan alle … Stunden" and "CVE-Abgleich alle … Stunden" (Verwaltung › Einstellungen) sets fixed times
of day instead, optionally only on some weekdays, in the browser's time zone; those take precedence over
the intervals. For the CVE sync the clock also offers "Nach Scan": the sync then has no runs of its own
and only runs right after each scan (scheduled or started by hand), as part of the scan pipeline.

### `config.yaml`

`config/config.yaml.example` documents all options: Proxmox nodes with their SSH settings, VMs to scan,
scanning the Proxmox host, discovery (packages, Docker, services, custom checks), advisory sources,
notifications and scan schedule. The file lives in the data volume; edit it there, e.g.

```bash
docker compose cp vigilance:/app/data/config.yaml .
# edit, then
docker compose cp config.yaml vigilance:/app/data/config.yaml && docker compose restart vigilance
```

## CLI

Run inside the container as the `vigilance` user:

```bash
docker compose exec -u vigilance vigilance vigilance <command>
```

| Command | Purpose |
|---|---|
| `scan-now [--full]` | Scan now and match the result; exits with 1 if the scan fails |
| `sync-cves [--source osv]` | Sync advisories now |
| `test-gotify` | Send a test notification |
| `config-check` | Validate the configuration |
| `list-nodes` | Show the configured Proxmox nodes |
| `db-upgrade` | Run database migrations (also done on start) |
| `token-rotate` | Create a new API token for write access (shown once) |
| `ssh-key-show` | Show Vigilance's public SSH key |
| `ssh-key-rotate` | Create a new SSH key; the old one is kept as `id_rsa.old-<time>` |
| `version` | Show the version |

## Web UI

- **Übersicht** (`/`): status of scan and sync, what can be fixed now, a card per host, containers with
  superfluous kernel packages, packages to look at first, 30-day trend. The bar on a host card shows
  every installed package (source package or Docker image) once, by its worst open finding, from
  harmless on the left to critical on the right: green for packages without a known vulnerability, pink
  for compilers whose question is open, violet for removable packages (old kernel headers, kernels in a
  container, compilers answered with "no"), grey for packages with only findings Debian rates as
  unimportant and for findings without a rating, then blue, yellow, orange, red for low to critical
  (striped if there is no fix yet, solid if an update or removal fixes it). Every present part is at least 4 px wide; the exact numbers are in the tooltip, the
  colours in the legend below the cards.
- **Hosts** (`/hosts`, `/hosts/{id}`): the list is sortable by its columns and groups running hosts,
  "Läuft, nicht gescannt" and "Gestoppt"; a right click (or ⋯) on a VM switches its scan on or off. Per
  container, VM or Proxmox host: the packages to fix with the commands, findings without a fix,
  findings that do not apply ("Nicht betroffen"), packages from other sources, compilers and old kernel
  headers, exceptions, scan problems; buttons for the actions.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/host-dark.png">
  <img src="docs/images/host-light.png" alt="Host docker-all: Befehle für Updates und zum Entfernen alter Pakete, Prüfung „unbedenklich“, Pakete mit Schwere und Anzahl Lücken" width="100%">
</picture>

- **Schwachstellen** (`/vulnerabilities`): by package or by vulnerability, filters (status, fix,
  severity, host), search incl. CVE IDs, detail panel with the solution and "Ausnahme anlegen".

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/cves-dark.png">
  <img src="docs/images/cves-light.png" alt="Schwachstellen nach CVE: offene Lücken mit Fix, sortiert nach Schwere und CVSS, mit Paket, Anzahl Hosts und Fix-Version" width="100%">
</picture>

- **Bedrohung** (`/threats`): the open vulnerabilities that are a real threat, in four levels (Akut, Hoch,
  Mittel, Gering), each with the reasons, the hosts and whether the package is in use there (listening
  on a port, loaded, not loaded), the advisory's workaround if it has one, and what to do next.
- **Verwaltung** (`/admin/…`): Quellen (sources on/off), Ausnahmen, Aktionen (log), Änderungsprotokoll (`CHANGELOG.md`; the footer of every page shows the installed version and links there), Einstellungen
  (schedule with the clock, API token, Gotify, access to the containers, SSH key) and Grenzen
  (limitations). „Behoben in 7 Tagen“ on the overview opens a log of all fixes.

## How it works

### Solutions and removal check

Every finding with a fix shows a solution: an update command, or – for an older version that stayed
installed next to a newer one (e.g. `libapt-pkg6.0` next to `libapt-pkg7.0` after a release upgrade) –
the command to remove it. An update is only suggested if the host's package sources offer a version at
or above the fix (`apt list --upgradable`); the age of the package lists is shown. In containers the scan
first runs `apt-get update` (as root) on every scan, so a security update published
since the last `apt update` is found; only the lists change, no package. The Proxmox host and VMs keep their
lists as they are.

Before suggesting a removal, each scan runs a read-only check on the host
(`vigilance/discovery/removal_check.sh`, nothing is changed):

- `apt-get -s purge <package>`: what apt would remove in addition
- running processes that still map a library of the package (same mount namespace, so not Docker
  containers)
- ELF files under `/usr/local` and `/opt` that reference one of its sonames
- `apt-cache policy`: whether the version is still in a package source, i.e. whether the removal can be
  undone

### Threat ranking

Two extra sources, both on by default and switchable under Quellen, add no findings; they only rank
the open ones on the threat page:

- **CISA KEV** (Known Exploited Vulnerabilities, `known_exploited_vulnerabilities.json`): CVEs with
  evidence of exploitation in the wild. The whole catalogue is stored (about 2000 entries).
- **FIRST EPSS** (`epss_scores-current.csv.gz`, about 3 MB): the daily probability that a CVE is
  exploited within 30 days. Only scores for CVEs Vigilance has advisories for are stored; it is fetched
  at most every 12 hours.

Each scan of a Debian/Ubuntu host also checks which packages are in use (read-only,
`vigilance/discovery/exposure.py`): the files mapped by running processes (`/proc/*/maps`) are looked
up with `dpkg-query -S`, and `ss -ltnup` gives the processes that listen on a port. Processes in Docker
containers (another root directory) are skipped. This needs root; containers reached with `pct exec`
are scanned as root. The Proxmox host itself is scanned as `vigilance-scan`; to check it too, install
the script and allow it via sudo, without arguments (run on the host, in the repository):

```sh
install -o root -g root -m 0755 vigilance/discovery/exposure_check.sh /usr/local/sbin/vigilance-exposure
echo 'vigilance-scan ALL=(root) NOPASSWD: /usr/local/sbin/vigilance-exposure ""' > /tmp/ve
visudo -cf /tmp/ve && install -o root -g root -m 0440 /tmp/ve /etc/sudoers.d/vigilance-exposure && rm /tmp/ve
```

The script only reads (`/proc`, `dpkg-query -S`, `ss`). Without the rule the host shows "unbekannt".
After an update of Vigilance that changes `exposure_check.sh`, install it again (the CHANGELOG says so).

| Level | When |
|---|---|
| Akut | in KEV and the package is loaded (or that cannot be determined) |
| Hoch | in KEV but not loaded; EPSS ≥ 10 % and loaded; critical and listening on a non-loopback address; reachable from the internet and high/critical or EPSS ≥ 1 % |
| Mittel | EPSS ≥ 1 % and loaded; high or critical and loaded |
| Gering | everything else |

For each listening port the page shows the address it listens on (all addresses, one IP, or only
loopback) and what the **Proxmox firewall** already does about it (`vigilance/discovery/firewall.py`,
read through the API): open to all, allowed only from certain sources (with the rule and its comment),
blocked, or no firewall active. These are listed under "Schon umgesetzt"; ports without such a rule
appear under "Was noch geht". Guest rules need only VM.Audit. The node's own rules and the datacenter
switch need Sys.Audit; without it the node shows "Firewall nicht lesbar", and for guests the page notes
that the datacenter switch could not be read. Rules are read top down, the first match decides; IP sets,
aliases, security groups and unknown macros are shown but not resolved. The firewall inside each
host is read too (`nft -j list ruleset` in the exposure check, `vigilance/discovery/guestfw.py`; iptables-nft
and ufw write nftables rules as well): base chains on the input hook and Docker's `DOCKER-USER` chain.
A connection must pass both layers, so the stricter one counts; the tooltip shows each. Ports Docker
publishes (DNAT, `docker-proxy`) are marked: rules in the input chain, ufw included, do not apply to them,
only `DOCKER-USER`. Only simple rules (protocol, port, source, `lo`, connection state, accept/drop/reject)
are understood; others are listed as not evaluated. Hosts with only iptables-legacy are not read. If every network port of a package is blocked, it counts as "geladen"
instead of "lauscht im Netz".

**From the internet.** Enter the router's port forwards under Verwaltung → Einstellungen ("Portweiterleitungen
des Routers"; Vigilance does not log in to the router). If the exposure check finds Zoraxy on a host (Docker
container `zoraxy` or `/opt/zoraxy/config`), it reads the routes and access rules from its configuration,
never credentials. A Zoraxy route counts as reachable from the internet if a forward sends 80 or 443 to the
Zoraxy host and its access rule is not limited to private addresses; country lists are shown as such (they
narrow who can connect, but an attacker with a server in an allowed country gets through). The threat page
lists all entry points in "Aus dem Internet erreichbar", marks the ports behind them, and a package
reachable from the internet with a high or critical finding (or EPSS ≥ 1 %) counts at least as Hoch
(`vigilance/cve/internet.py`).

**All suggestions at once.** "Ports ohne Einschränkung" on the threat page lists every listening port of a
container or VM that no firewall restricts (not only ports with a finding), with a proposal: only Zoraxy
if a Zoraxy route points to it, otherwise the guest's LAN (/24) plus the networks already used as sources
in other guest rules (such as the VPN). Ports the router forwards straight to a guest stay open. Pick
rows, adjust the sources, check the preview per host, activate: one change per host, each with the same
probe and 5-minute trial as below.

**Restricting a port.** For a port of a container or VM that no firewall restricts, "Einschränken…"
opens a dialog: choose the sources (Zoraxy, the LAN, sources already used in other rules, or your own),
look at the preview, activate. Vigilance (`vigilance/actions/firewall_apply.py`) adds to the guest's
Proxmox firewall one ACCEPT rule per source and a DROP rule for everyone else, only for that port, each
with the comment `Vigilance #<n>`. If the guest firewall is off it is switched on with input policy
ACCEPT, so all other ports stay as they are; a missing `firewall=1` on the network card is set (the
guest's network may drop for a moment). If the Proxmox node is among the allowed sources, Vigilance checks
from the node that the port still answers and undoes the change at once if not. Every change waits for
"Behalten"; without it a watchdog undoes it after 5 minutes. "Rückgängig" removes only the rules with
the change's marker and restores the options and the network card. All changes are listed under
Verwaltung → Firewall-Änderungen (time, host, ports, sources, status, who, result, state before), each
active one with "Rückgängig". If the guest's firewall options or network card were changed by hand
since, Vigilance asks first and can then remove only its own rules, leaving the rest as it is now. The node and the datacenter firewall
are never changed. Needs `VM.Config.Network` for the token (this right also allows changing the guests'
other network settings).

**The router.** Under Verwaltung → Einstellungen → Router, Vigilance can read an Asuswrt router over SSH
after each scan (`vigilance/discovery/router.py`): model and firmware, whether the router's firewall is on,
the port forwards and UPnP mappings, SSH and web access, and which of the router's own services listen on
all or the public address (with the firewall off, those are reachable from the internet). Firmware
vulnerabilities come from NVD by CPE (only while the NVD source is on; it is on by default for this
reason) (`cpe:2.3:o:asus:<model>_firmware`), compared only within the same
firmware line (ASUS's 9.0.0.4 beta bounds are ignored for 3.0.0.4 releases), and marked if in CISA KEV.
NVD maps only part of ASUS's advisories to models, so an empty list is no all-clear. Vigilance's public
key must be in the router's authorized keys; Asuswrt has no read-only account, so that key gives full
admin access to the router. The result shows on the Hosts and Bedrohung pages.

If Debian rates a vulnerability "unimportant", it counts as Gering; a KEV entry only drops one level.
Workarounds come from the "Workarounds"/"Mitigation" section of an advisory (GitHub advisories); if there
is none, the page says so instead of making one up.

### Actions

Every run needs the API token and shows a preview first: the commands, what is skipped and why, and
what `apt-get -s` says would change.

- **Vorschläge umsetzen**: `apt-get install --only-upgrade` for packages whose fix is in the host's
  package sources, `apt-get purge` for old packages whose removal check is "ok", the kernel cleanup if
  nothing else would be removed, headers of kernels that are gone, and compilers answered with "no".
- **Vollständiges Upgrade**: `apt-get update && apt-get full-upgrade` (`dist-upgrade` on the Proxmox
  host), non-interactive, existing configuration files are kept.
- **Kernel aufräumen** (containers only): a container always runs the host's kernel, so kernel
  packages in it are never loaded. They come in e.g. with the `wireguard` meta package.
- **SSH-Dienst abschalten / einschalten** (containers only, and only if the node uses `pct`): on the host
  page, panel "SSH im Container". Vigilance does not need sshd in a container it reaches through `pct
  exec`. The action runs `systemctl disable --now` for `ssh.socket` and `ssh.service` (whichever exists
  and is enabled or active), notes them in `/var/lib/vigilance/ssh-units` and checks that port 22 no
  longer listens. "Einschalten" enables the noted units again. The package stays installed, so apt
  updates keep working; you still get in with `pct enter <id>` on the Proxmox host. On the threat page, "Ports ohne
  Einschränkung" offers the action for all such containers at once; right after it Vigilance reads the
  container's listening ports again.

Containers (through `pct exec` or by SSH) and VMs switched on for scanning are changed as root. "All" on
the Hosts page means all running containers and those VMs, never the Proxmox host. With "Vorher Snapshot
anlegen" (on by default) each container or VM gets a snapshot right before its commands run; if that
fails, the host is left unchanged (see the token rights in step 2). Up to 4 hosts run in parallel; a host
with `apt-cacher-ng` runs first and alone, because the others may download through it. Output, exit code
and snapshot name of every run are kept, and a scan starts afterwards. Vigilance never reboots anything
and never rolls back a snapshot; that is done in Proxmox.

### VMs

Every VM appears in the host list. Running VMs that are not scanned are grouped as "Läuft, nicht
gescannt". Switch scanning on with a right click on the row (or its ⋯ button) › "Für den Scan
aktivieren …", optionally with an IP; a scan starts right away. That choice is stored in the database
and takes precedence over `config.yaml`, where VMs can also be listed under the node. Scanned VMs are
handled like containers, but always by SSH as root with Vigilance's key (there is no `pct exec` for VMs),
apt only. Windows and Home Assistant OS are
not supported and cannot be switched on; they get an (i) with the reason. Windows is recognised by the
VM's OS type. Home Assistant OS has the generic type "l26", so Vigilance asks the QEMU guest agent of a
running VM (token right `VM.GuestAgent.Audit`) and otherwise looks for "haos" or "Home Assistant OS" in
the name or description:

```yaml
proxmox:
  nodes:
    - name: pve
      vms:
        - 201                           # IP from the QEMU guest agent
        - {vmid: 202, ip: 192.0.2.202}  # fixed IP
```

Put Vigilance's public key into `/root/.ssh/authorized_keys` of the VM. For the guest agent the token
needs `VM.GuestAgent.Audit` (see Quick start).

### The Proxmox host

Scanning the host is optional and uses the unprivileged user `vigilance-scan` (created as in step 4, the
`useradd` … `chmod 600` lines), so the scan itself gets no root access.

Then set `scan_host: true` under the node's `ssh:` in `config.yaml` (`host_user` defaults to
`vigilance-scan`). The host appears as "Proxmox-Host". Without root, the removal check cannot see
processes of other users; the UI says so. Packages built by Proxmox (`pve-*`, `proxmox-*`) are not in
the Debian advisory data, so findings cover the Debian packages on the host.

To let Vigilance run apt on the host too (host detail › "Vorschläge umsetzen" / "dist-upgrade", always
alone and with an explicit confirmation), add a sudo rule. sudo for apt-get is effectively root:
apt-get options can run arbitrary commands.

```bash
visudo -f /etc/sudoers.d/vigilance-scan
# content:
Defaults:vigilance-scan env_keep += "DEBIAN_FRONTEND NEEDRESTART_MODE NEEDRESTART_SUSPEND APT_LISTCHANGES_FRONTEND LC_ALL"
vigilance-scan ALL=(root) NOPASSWD: /usr/bin/apt-get
```

Without it the preview says that the rule is missing and nothing runs. On the host, apt runs detached
(nohup) and Vigilance polls for the result, so a dropped SSH connection does not interrupt it.

### Let Vigilance put its key into new containers

Only for nodes whose containers are reached directly by SSH. With the switch "Schlüssel in neue
Container selbst eintragen" (Verwaltung › Einstellungen › Proxmox und SSH; off by default), a running
container that rejects Vigilance's key gets it from the Proxmox host
during the scan, and the scan goes on. The host runs only `scripts/vigilance-install-key`, which has the
public key built in, through its own sudo rule for `vigilance-scan`. VMs are left out. On pve:

```bash
PUB='ssh-ed25519 AAAA… vigilance@…'   # from: vigilance ssh-key-show
sed "s|__VIGILANCE_PUBLIC_KEY__|$PUB|" scripts/vigilance-install-key > /tmp/vik
install -o root -g root -m 0755 /tmp/vik /usr/local/sbin/vigilance-install-key && rm /tmp/vik
echo 'vigilance-scan ALL=(root) NOPASSWD: /usr/local/sbin/vigilance-install-key' > /tmp/vk
visudo -cf /tmp/vk && install -o root -g root -m 0440 /tmp/vk /etc/sudoers.d/vigilance-keys && rm /tmp/vk
```

If Vigilance gets a new key pair, install the script again with the new key.

### Compilers and old kernel headers

The scan also looks for compilers and build tools (`build-essential`, `gcc`, `g++`, `clang`, `dkms`, and
versioned compilers such as `gcc-14` when their meta package is not installed, e.g. as a build dependency
of a setup script).
They are no standard part of Proxmox or of a container template, but Vigilance cannot tell whether
something is compiled on the host or whether DKMS modules must be rebuilt after a kernel update. The host
page therefore asks "Werden diese Werkzeuge noch gebraucht?" and shows the DKMS modules. Only after "Nein"
do they go into "Vorschläge umsetzen", with `purge --autoremove`. Unrelated packages that autoremove would
take along only because they are marked as automatically installed are kept with apt's `name+` syntax,
which also marks them as manually installed (on pve that was `sudo`). It is one apt-get command, so the
preview simulates it and the sudo rule for apt-get covers it on the Proxmox host. If something depends on
the tools, nothing is suggested and the host page says why. Header packages of kernels that are no longer
installed (`proxmox-headers-6.2…` after the move to 7.0) are always suggested. The answer is stored per
host and can be reset.

### Packages from vendor repositories

Debian has no advisories for software installed from a vendor's own apt repository. Each scan records
where every installed package comes from (`apt-cache policy`), and the host detail lists packages from
other sources as "Geprüft" (checked another way), "Nur Debian-Daten" or "Keine Sicherheitsdaten". Some
are checked against the Go vulnerability data on OSV by their Go module:

| deb package | Go module |
|---|---|
| `tailscale` | `tailscale.com` |
| `crowdsec` | `github.com/crowdsecurity/crowdsec` |
| `containerd.io` | `github.com/containerd/containerd` (`/v2` for 2.x) |

`docker-ce` is deliberately not mapped: the advisories on `github.com/docker/docker` carry no fixed
version, and Docker 29 releases do not map onto the `github.com/moby/moby/v2` module versions.

**Tailscale security bulletins.** Recent Tailscale issues are not in the Go data. If `tailscale` is
installed, Vigilance reads https://tailscale.com/security-bulletins/index.xml. Versions and platforms
are only in the text, so each bulletin is classified; only client issues with a recognised fixed
version become findings. The sources page shows the counts and lists the unrecognised ones.

**Operating systems.** Reviewed entries of the Go vulnerability database list the affected systems
(`goos`). If that list does not include Linux, the finding gets the status "Nicht betroffen" instead of
"open". The same happens to kernel CVEs on hosts where the only packages built from Debian's kernel
source `linux` are header or build files (`linux-libc-dev`, `linux-headers-*`, `linux-kbuild-*`): they
contain no kernel. If only the text names another system, Vigilance shows a hint ("laut Meldung nur
FreeBSD") but does not hide the finding by itself.

### Limitations

What Vigilance does not see, or only judges roughly, is described in
[docs/LIMITATIONS.md](docs/LIMITATIONS.md) (German). The same text is shown in the UI under
Verwaltung › Grenzen; findings from less precise sources carry an (i) with the specific limitation.

## Development

```bash
pip install -e ".[dev]"

export VIGILANCE_DATABASE_URL=postgresql+asyncpg://vigilance:vigilance@localhost:5432/vigilance
export VIGILANCE_CONFIG_PATH=./config/config.yaml.example
alembic upgrade head
uvicorn vigilance.main:app --reload --port 8000
```

### Tests

```bash
python -m pytest tests/unit                       # SQLite
VIGILANCE_TEST_PG_URL=postgresql+asyncpg://vigilance:vigilance@localhost/vigilance_test \
  python -m pytest tests/unit                     # SQLite and PostgreSQL
VIGILANCE_E2E=1 VIGILANCE_E2E_CHROME=/usr/bin/google-chrome \
  python -m pytest tests/e2e                      # browser tests (needs playwright and Chrome)
```

Use `python -m pytest` (not `pytest`), so the project directory is on the import path. GitHub Actions
runs all three on every pull request and on pushes to `main`.

`ruff` and `mypy` are configured in `pyproject.toml`, but the code base is not lint-clean yet and CI
does not run them.

### Deploy with deploy.sh

`deploy.sh` copies the current commit to a Proxmox host and rebuilds the container there. The target
comes from `~/.config/vigilance/deploy.env` (or the environment), not from the repository:

```bash
PROXMOX_HOST=192.0.2.49   # Proxmox host, reachable as root via SSH
CONTAINER_ID=123          # LXC running Vigilance
```

## Project structure

```
vigilance/
├── .github/workflows/      # CI: tests
├── config/                 # config.yaml.example, logging
├── docker/                 # Dockerfile, docker-compose.yml, entrypoint
├── docs/                   # LIMITATIONS.md (shown in the UI), images/ (README screenshots)
├── scripts/                # distribute-ssh-key.sh, vigilance-install-key
├── tests/                  # unit and browser tests
├── vigilance/              # Python package
│   ├── actions/            # running fixes (preview, batches, log, snapshots)
│   ├── api/                # FastAPI routes
│   ├── cli/                # command line
│   ├── core/               # auth, scheduler and schedule, notifications, settings from the UI
│   ├── cve/                # advisory sources, matching, version comparison
│   ├── database/           # SQLAlchemy models, migrations, CRUD
│   ├── discovery/          # Proxmox API, SSH and pct access, packages, removal and build-tool checks
│   └── web/                # templates, CSS, JavaScript
├── CHANGELOG.md
├── deploy.sh
└── pyproject.toml
```

## License

No license has been chosen yet. Until there is one, the usual copyright applies: you may read the code
and fork it on GitHub, but not use, modify or redistribute it.

## Contributing and support

Questions, bugs and ideas: please open an issue. Pull requests are welcome once a license is in place;
please run the tests before opening one.
