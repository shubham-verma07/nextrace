# Deploying NexTrace

## 1. Requirements

- A Linux host on the network you want to monitor (physical machine, VM or a small box like a NUC or
  Raspberry Pi 4/5 with a 64-bit OS). Discovery and duplicate-IP detection see only the **layer-2
  segments the host is attached to**; remote subnets get ICMP/TCP/SNMP visibility but no MAC addresses.
- Docker Engine 24+ with the Compose plugin (v2).
- Ports: `8080/tcp` for the web UI (configurable). The API (8000), PostgreSQL (55432) and the Docker
  socket proxy (23750) listen on `127.0.0.1` only.
- Roughly 1 CPU core and 1 GB RAM for a few hundred monitored devices. Disk use depends on retention
  (see section 7).

Docker Desktop on macOS/Windows does **not** work for monitoring: its containers live in a VM, so host
networking, ARP and host metrics describe that VM, not your LAN.

## 2. Install

```bash
git clone <repository> nextrace
cd nextrace
scripts/generate-env.sh        # optional: writes .env with random secrets and prints the admin login
docker compose up -d --build
docker compose ps              # db, api and web healthy; worker and docker-proxy running
```

Without a `.env`, everything still starts:

- The database password defaults to a fixed value (the database only listens on loopback).
- The encryption key is generated once and stored in the `nextrace-data` volume.
- The initial admin password is generated and printed once:

```bash
docker compose logs api | grep "initial admin"
```

Sign in at `http://<host>:8080`, then change the password under **Settings → My account**.

### First steps in the UI

1. **IPAM → Subnets → Auto-detect** adds the host's directly connected subnets (Docker bridges excluded).
2. **IPAM → Discovery**: scan a subnet. Hosts are merged into the IP inventory, and you can import them as
   devices.
3. **Devices**: enable heartbeat monitoring per device (ICMP, TCP, HTTP or HTTPS). Mark your router as
   *gateway*.
4. **Routers & Switches → SNMP credentials**: add v3 (or v2c) credentials, then assign them to devices.
5. **Alerts → Notification channels**: add email, Telegram or webhook. Use **Test** to verify.

## 3. What runs where

| Service | Image | Network | Privileges |
| --- | --- | --- | --- |
| `db` | postgres:16-alpine | bridge, port published on 127.0.0.1:55432 | default |
| `api` | built from `backend/` | host (binds 127.0.0.1:8000) | uid 10001, `cap_drop: ALL`, `cap_add: NET_RAW`, read-only rootfs |
| `worker` | same image, `python -m app.worker.main` | host | same as api |
| `web` | built from `frontend/` (nginx) | host (binds :8080) | default nginx |
| `docker-proxy` | tecnativa/docker-socket-proxy | bridge, 127.0.0.1:23750 | socket mounted read-only, only `CONTAINERS` and `INFO` endpoints, `POST=0` |

### Why host networking

ARP sweeps, duplicate-IP detection (several MACs answering one IP), ICMP heartbeats with accurate
latency, mDNS, and host interface counters all need the host's real network namespace. On a Docker
bridge, NexTrace would only see the bridge. The API also uses host networking because the IP conflict
diagnostic and ping/traceroute run there.

### Why `NET_RAW` and nothing else

- The ARP scanner opens an `AF_PACKET` socket.
- `ping` needs ICMP sockets.
- `mtr-packet` (used by MTR) needs raw ICMP/UDP sockets.
- `nmap` uses raw sockets for host discovery and, only if an admin enables it, OS detection. Port scans
  themselves are TCP connect scans and need no capability.

The image grants `cap_net_raw` to the Python interpreter, `ping`, `mtr-packet` and `nmap` as **file
capabilities**, so they run as the unprivileged `nextrace` user. The container's bounding set contains only `NET_RAW`. You can
check this:

```bash
docker compose exec api sh -c 'id; grep Cap /proc/self/status'
# uid=10001(nextrace) ... CapBnd: 0000000000002000   (= CAP_NET_RAW only)
```

`no-new-privileges` is deliberately **not** set on api/worker, because it would stop the file capability
from taking effect. Nothing is privileged, and no `NET_ADMIN` or `SYS_ADMIN` is granted.

Without `NET_RAW`, NexTrace still works, with degraded results:

- Discovery falls back to the kernel neighbor cache plus `nmap`/TCP probes.
- Duplicate IPs can then only be *suspected*, not confirmed.
- ICMP heartbeats report monitoring errors, which are not counted as downtime.

**Settings → Runtime** shows which capabilities are available.

### Flow collection (optional)

NexTrace can receive NetFlow v5/v9, IPFIX and sFlow v5 from routers, firewalls and switches. It is
**off by default**. To enable it:

1. **Settings → Flow collection**: enable the collector and choose the UDP ports (defaults 2055 for
   NetFlow/IPFIX and 6343 for sFlow). Optionally restrict which exporter IPs are accepted.
2. Allow those UDP ports in the host firewall. The worker uses host networking, so no port mapping is
   needed in `docker-compose.yml`.
3. Point your exporter at the NexTrace host. Sampled flows are scaled by the sampling rate the exporter
   reports.

Per-host traffic, top talkers and conversations then appear under **Bandwidth → Flows** and on each
device's **Traffic** tab. Without flows, NexTrace only shows interface counters and says so; it never
spreads host-interface traffic across devices.

### Port scanning scope

**Settings → Port scanning** controls profiles, concurrency, rate, timeouts, the schedule, and scope.
By default targets must be inside an IPAM subnet, public addresses are refused, and nmap OS detection
(`-O`) is off. OS detection needs `NET_RAW`; if it is not available, NexTrace reports that and keeps the
other evidence.

## 4. Host monitoring

The api and worker mount these host paths read-only:

```
/proc -> /host/proc   CPU, memory, load, processes, connections, network counters
/sys  -> /host/sys    interfaces, link speed, block devices, md RAID, hwmon temperatures
/     -> /host/root   filesystem usage of host mount points, OS release
```

The worker sets `psutil.PROCFS_PATH=/host/proc` and reads host mounts from `/host/proc/1/mounts`.
Because of host networking and these mounts, **System & Network Utilities** describe the host.
**Settings → Runtime** and **System Overview** show the effective *monitoring scope* ("host" or
"container"). If you disable the mounts (`NEXTRACE_HOST_MONITORING=false`), the pages say they describe
the container.

### Host root mount

Docker requires the `rslave` propagation mode to bind-mount `/`, and `rslave` requires the host's `/` to
be a shared mount. This is the default on systemd distributions, and the same requirement applies to
Prometheus node-exporter. If `docker compose up` fails with *"path / is mounted on / but it is not a shared
or slave mount"*, either run `sudo mount --make-rshared /`, or drop the root mount with an override file:

```yaml
# docker-compose.override.yml
services:
  api:    { volumes: [ "/srv:/host/root:ro" ] }   # any directory not containing /var/lib/docker
  worker: { volumes: [ "/srv:/host/root:ro" ] }
```

Filesystem usage then covers only what the container can see.

### What is never collected

- SMART data needs smartmontools and raw disk access, which NexTrace does not request.
- Hardware RAID controllers are not queried.
- IPMI and fan speeds are not collected.
- Temperatures appear only when the kernel exposes hwmon sensors (VMs usually do not).

The UI says when data is unavailable. It never estimates it.

## 5. SNMP requirements

- Reachability: UDP 161 from the NexTrace host to the device.
- SNMPv3 with `authPriv` (SHA-256/AES) is recommended. v2c sends the community in clear text, and the UI
  warns about it.
- A read-only view is enough. NexTrace never issues SET requests.
- MIBs used:

| MIB | Data |
| --- | --- |
| SNMPv2-MIB (system group) | System information |
| IF-MIB `ifTable` + `ifXTable` (64-bit HC counters, `ifAlias`, `ifHighSpeed`) | Interfaces |
| ENTITY-MIB | Serial and model, where exposed |
| BRIDGE-MIB `dot1dTpFdbTable` / Q-BRIDGE-MIB `dot1qTpFdbTable` | MAC tables |
| LLDP-MIB, CISCO-CDP-MIB | Neighbors |

- Each device has its own poll interval (default 300 s). Interface rates come from counter deltas.
  32-bit wraps are corrected, and resets (reboots) produce no sample instead of a fake spike.
- SNMP secrets are encrypted in the database. The API never returns them, and they never appear in logs
  or the audit trail.

Discovery can also try SNMP sysDescr during scans. Select the credentials to try under
**Settings → Discovery**.

## 6. DHCP leases (optional)

To enrich discovery with hostnames from a dnsmasq or ISC dhcpd server on the same host, mount the lease
file read-only and list it:

```yaml
# docker-compose.override.yml
services:
  worker:
    volumes: [ "/var/lib/misc/dnsmasq.leases:/leases/dnsmasq.leases:ro" ]
    environment: { NEXTRACE_DHCP_LEASE_FILES: /leases/dnsmasq.leases }
```

### Router DHCP client list (Airtel and other consumer routers)

The Airtel Xstream (ZTE) router shows its DHCP clients only in its web interface and has no documented
read-only API, SNMP or NetFlow that NexTrace can rely on. NexTrace therefore does **not** log in to the router
or scrape its pages. Instead:

1. Open the router's DHCP client list in a browser, select the table and copy it (or export it, if the router can).
2. In NexTrace go to **IPAM → DHCP Leases → Import leases**, paste, and give the source a name (e.g. `airtel`).

Rows need one IPv4 and one MAC each; hostname, remaining lease time and the router's port/Wi-Fi label are
read when present. Importing again under the same name replaces that source's leases. Imported leases:

- name hosts that discovery actually finds, and pair their IP with a MAC;
- fill an empty hostname or connection type (wired / Wi-Fi) on devices with the same MAC, with history;
- never mark a device online, never create a device, never move a device's IP;
- expire at their lease expiry, or 24 hours after import when the router gave none.

The router's interface label (for example `LAN1`) is the router's own port. A device behind the unmanaged
D-Link switch shows the router port the switch is plugged into; it says nothing about the switch port.

## 6b. LAN discovery, unmanaged switches and IP history

### Checking that discovery can see your LAN

Open **IPAM → Discovery → Diagnostics** (or `GET /api/discovery/diagnostics`). The worker re-checks every
5 minutes and reports, with a fix for each failed check:

| Check | What it means |
| --- | --- |
| Network mode | `host` is required. If the default route goes through a `veth` with a peer namespace, the container is on a Docker bridge and would only see `172.x` addresses. |
| LAN interface | The physical interface and subnet that discovery uses (for example `enp3s0 192.168.1.0/24`). Docker (`docker0`, `br-<id>`, `veth*`), CNI, VPN and tunnel interfaces are never scanned as the LAN. Set **Settings → Discovery → LAN interface** to override the automatic choice. |
| Raw socket / capabilities | Reads `CapEff` from `/proc/self/status`. `CAP_NET_RAW` is needed for the ARP sweep, ICMP and the passive listener. `NET_ADMIN` and privileged mode are **not** needed. |
| ICMP, neighbors, gateway | Whether ping works, whether the kernel neighbor table has LAN entries, and whether the gateway answers ARP and ping. |
| DHCP leases, nmap | Optional sources. |

From the shell:

```bash
docker compose logs worker | grep -i discovery
docker compose exec worker sh -c 'grep CapEff /proc/self/status; ip -4 route show default'
```

If the report says "bridge mode", make sure `network_mode: host` is set on api and worker (it is in the
shipped `docker-compose.yml`) and that no override replaces it. On Docker Desktop (macOS/Windows) host
networking does not reach the physical LAN; run NexTrace on a Linux host.

### How discovery works behind a switch

Every host on the same layer-2 segment, including hosts behind an unmanaged switch, answers ARP. NexTrace
combines an ARP sweep of the LAN subnet, ICMP, the kernel neighbor table, DHCP lease files (when mounted),
reverse DNS, mDNS, the MAC vendor database, optional SNMP and LLDP/CDP. The worker also **listens
passively** (nothing is sent) for DHCP client broadcasts, which give hostnames even when the ISP router
exports no lease table, and for LLDP frames from managed switches.

Scans run automatically: incremental (ARP sweep and deep probes only for new hosts) every 15 minutes and a
full scan every 6 hours, both configurable. **Scan now** starts one immediately; a second request for an
overlapping range returns the running scan instead of starting a duplicate. Scans have a timeout, a retry
and a log. A host is marked offline only after `mark_offline_after_scans` missed scans **and** when it
has not been seen for `offline_after_minutes`.

### Unmanaged switches

Use **Devices → Add unmanaged switch** (pre-filled for a D-Link DGS-1024D, 24 ports). IP and MAC are
optional. An unmanaged or inventory-only device never gets SNMP polling, never gets ICMP heartbeats
without a management IP, and never raises offline or availability alerts. Its status is **Inventory
Only**, and monitoring capability is **Not Supported**.

An unmanaged switch has no management plane, so NexTrace **cannot** know which devices or ports are behind
it. Use **Attach to switch** (Devices) or **Attach devices** (Topology) to record it yourself. Such links
are drawn dashed (inferred) until you mark them verified, which draws them solid. Ports are only shown if
you enter them. LLDP, CDP and SNMP forwarding tables from managed switches still create confirmed links
automatically.

### Device identity and IP history

Devices are matched by MAC first, then by the existing record, and only then by IP (a temporary identity
upgraded when the MAC is seen). Locally administered ("randomized") MACs are flagged, and devices are
never merged on hostname or vendor. When a known MAC appears on a new IP, NexTrace records `ip_changed`
on the new address and `ip_released` on the old one, updates the same device, and keeps the old
association in **IPAM → IP History** (filter by MAC, or open the MAC timeline).

## 7. Data retention and storage

| Data | Default | Setting |
| --- | --- | --- |
| Raw heartbeat, traffic and system samples | 7 days | Settings → Retention → raw |
| Hourly rollups (used for ranges beyond raw data) | 365 days | hourly |
| Events / resolved alerts / diagnostics / scans / audit | 90 / 180 / 30 / 30 / 365 days | per item |

Rollups run every 10 minutes and cleanup every 6 hours, in batches. Rough sizing: one device checked
every 60 s produces about 10k raw samples a week (≈2 MB). One monitored interface sampled every 30 s
produces about 20k samples a week.

Endpoint agent data has its own retention (Settings → Retention): raw samples 7 days, 1-minute rollups
30 days, 5-minute 90 days, hourly 365 days, daily 730 days, agent events 90 days. Raw agent tables are
partitioned by day, so expiring them drops whole partitions instead of deleting rows.

Sizing, measured on PostgreSQL 16 with the default 5 s interval: a sample is about 8 rows (counted
interfaces, non-zero categories, active applications), roughly 2 KB with indexes. One endpoint therefore
writes about **250 MB of raw rows per week**, plus about 100 MB of 1-minute rollups per 30 days. For
50 endpoints with the default retention plan on roughly **15–20 GB** of database disk. To use less, lower
*Endpoint agent raw samples* to 2–3 days (rollups keep long-range charts working) or raise the application
sampling interval to 15–30 s.

### Backup and restore

```bash
scripts/nextrace.sh prod backup /srv/backups          # pg_dump (custom format) + the secret key
scripts/nextrace.sh prod restore /srv/backups/nextrace-prod-20261203-0300.dump
```

`backup` writes `<project>-<time>.dump` and `<project>-<time>.secret` (mode 0600). Copy both off the host.
The secret key decrypts stored SNMP credentials and notification secrets; without it a restore loses them.
`restore` asks for confirmation, stops api/worker/web, recreates the database from the dump and starts
everything again (migrations then bring an older dump up to date). Schedule backups with cron, for example
`15 2 * * * cd /opt/nextrace && NEXTRACE_YES=1 scripts/nextrace.sh prod backup /srv/backups`.

## 8. HTTPS and reverse proxies

Endpoint agents only connect over HTTPS, so production needs TLS. Two options:

- **Bundled listener.** Put `fullchain.pem` and `privkey.pem` in `deploy/tls/` (or `NEXTRACE_TLS_DIR`).
  The web container then also serves HTTPS on `NEXTRACE_HTTPS_PORT` (8443), with HTTP/2 and HSTS on that
  listener only. `scripts/make-tls-cert.sh <host-ip-or-name>` creates a private CA (`ca.pem`, give it to
  agents; `ca.key`, keep offline) and a server certificate for the names you pass. No address is built in.
- **Your reverse proxy** (Caddy, Traefik, nginx) with TLS, proxying to `http://<host>:8080` and sending
  `X-Forwarded-Proto: https`. The API trusts forwarded headers only from 127.0.0.1, so the proxy must run on
  the same host; otherwise agents are refused as plain HTTP.

In both cases set `NEXTRACE_COOKIE_SECURE=true` (the production env file does). The bundled nginx sends a
strict CSP, `X-Frame-Options: DENY`, `nosniff` and `Referrer-Policy` headers, and allows agent uploads up to
16 MB on `/api/agent/` (the UI limit stays 2 MB).

## 8b. Development and production instances

Development (e.g. a workstation) and production (a dedicated host) are separate Compose projects with their
own env file, database volume, data volume and secrets. Nothing in the code names either host.

```bash
# on the production host
git clone <repository> /opt/nextrace && cd /opt/nextrace
scripts/nextrace.sh prod init                     # .env.prod from deploy/env/prod.env.example, random secrets
scripts/make-tls-cert.sh <production-ip-or-name>  # or copy your own certificate to deploy/tls/
scripts/nextrace.sh prod up                       # asks before changing anything
```

`scripts/nextrace.sh dev ...` does the same with `.env.dev` and the `nextrace-dev` project. Production also
applies `docker-compose.prod.yml` (Secure cookies, memory limits). `prod up`, `prod down` and `prod restore`
always ask first (set `NEXTRACE_YES=1` only in scripted, reviewed jobs). Agent installers and signed update
packages go in `agent-releases/` (mounted read-only; see docs/ENDPOINT_AGENT.md).

## 9. Upgrades and rollback

```bash
scripts/nextrace.sh prod backup /srv/backups      # always before an upgrade
git fetch && git checkout <release-tag>
scripts/nextrace.sh prod up                       # the api runs `alembic upgrade head` before starting
```

Migrations are additive (new tables and columns only), so the previous release keeps working against the
upgraded schema. To roll back: `git checkout <previous-tag> && scripts/nextrace.sh prod up`. If a release
must be removed completely, restore the backup taken before the upgrade. Migration 0004 (endpoint agents)
and 0005 (imported DHCP leases) can be reversed with `alembic downgrade 0003`; this drops only their own
tables.

## 10. Configuration reference

All variables are optional. See `.env.example`.

| Variable | Default | Purpose |
| --- | --- | --- |
| `POSTGRES_PASSWORD` | `nextrace-change-me` | database password |
| `NEXTRACE_SECRET_KEY` | generated | 32+ chars, encrypts secrets at rest |
| `NEXTRACE_ADMIN_USER` / `_PASSWORD` | `admin` / generated | initial admin (first start only) |
| `NEXTRACE_HTTP_PORT` | 8080 | web UI port |
| `NEXTRACE_API_PORT` | 8000 | API port (loopback) |
| `NEXTRACE_DB_PORT` | 55432 | PostgreSQL port (loopback) |
| `NEXTRACE_DOCKER_ENABLED` | true | read-only Docker page |
| `NEXTRACE_DOCKER_PROXY_PORT` | 23750 | socket proxy port (loopback) |
| `NEXTRACE_HOST_MONITORING` | true | use the /host mounts |
| `NEXTRACE_COOKIE_SECURE` | false | set true behind HTTPS |
| `NEXTRACE_SESSION_HOURS` | 12 | session lifetime |
| `NEXTRACE_DHCP_LEASE_FILES` | empty | comma-separated lease files |
| `NEXTRACE_LOG_LEVEL` | INFO | log level |
| `NEXTRACE_HTTPS_PORT` | 8443 | HTTPS listener (only when a certificate is present) |
| `NEXTRACE_TLS_DIR` | `./deploy/tls` | directory with `fullchain.pem` and `privkey.pem` |
| `NEXTRACE_AGENT_RELEASES_DIR` | `./agent-releases` | signed agent installers/updates (read-only mount) |
| `NEXTRACE_NETFLOW_PORT` / `NEXTRACE_SFLOW_PORT` | 2055 / 6343 | published flow ports in bridge mode only |
| `COMPOSE_PROJECT_NAME` | `nextrace` | set per instance by the dev/prod env files |

Monitoring intervals, thresholds, discovery limits and diagnostics policy are runtime settings in the UI
(**Settings**), validated against fixed bounds. For example, the heartbeat interval cannot go below the
configured minimum, which defaults to 10 s.

## 11. Troubleshooting

| Symptom | Cause / fix |
| --- | --- |
| Discovery only finds `172.x` addresses, or Diagnostics says *bridge mode* | api/worker are not on host networking. Restore `network_mode: host`. |
| Devices behind the switch are missing | Open **IPAM → Discovery → Diagnostics**. Check the LAN interface and `CAP_NET_RAW`. |
| Discovery warns "ARP sweep skipped: subnet is not directly connected" | The host has no interface in that subnet. Only ICMP/TCP/SNMP results are possible there. |
| "Raw-socket ARP unavailable" in Settings → Runtime | The container lacks `NET_RAW`, or a security profile blocks file capabilities. |
| All ICMP checks show *monitoring error* | `ping` cannot open a socket (missing `NET_RAW`). This is not counted as downtime. Fix the capability or switch the device to TCP checks. |
| Docker page says "Cannot reach Docker API" | The `docker-proxy` container is not running, or `NEXTRACE_DOCKER_PROXY_PORT` changed. |
| Charts show shaded gaps | The worker was not running or was overloaded. Check the **System Overview → Monitoring worker** table. |
| A "Monitoring worker failure" alert | Worker jobs stopped reporting (checked every minute). Run `docker compose logs worker`. |
| `Cannot listen on udp/6343: [Errno 99]` | The flow listen address does not exist in the worker's network namespace (for example the host's LAN IP inside a bridge container). Use `0.0.0.0`. Settings now refuses such addresses, and the collector retries with back-off instead of staying failed. |
| Flow collector shows *Waiting for exporters* | Listening correctly, but nothing has sent flows. The Airtel router and the D-Link switch export none; per-device bandwidth comes from endpoint agents. |
| Agents fail with `403 HTTPS is required` | They reached port 8080. Point them at `https://<host>:8443` and make sure a certificate is installed. |
| Endpoint Agents shows no installers | Copy the built MSI/DEB into `agent-releases/<version>/` (see docs/ENDPOINT_AGENT.md). |
| Bandwidth tabs are empty | No endpoint agents are enrolled or reporting. NexTrace does not estimate per-device traffic. |

## Verification

This section records what was verified while building NexTrace and what was not.

**Verified live** (Linux VM, PostgreSQL 16, real processes):

- Login, sessions, CSRF rejection, RBAC (viewer blocked from mutations), and SNMP secrets never
  returned or written to the audit log. These are automated in `backend/tests` (88 tests, including fingerprinting, port parsing, banner
  detection, flow parsing and settings validation).
- Subnet auto-detection, plus discovery of a Docker lab network with raw ARP, ICMP, `nmap -sn`, TCP probes
  and reverse DNS. Vendor lookup came from the nmap OUI database.
- A **confirmed duplicate IP** using two network namespaces answering ARP for the same address, both from
  a discovery scan and from the IP conflict diagnostic. The alert and event fired.
- Heartbeat over ICMP, TCP and HTTP:
  - Stopping a container produced an outage only after the failure threshold.
  - Restarting it produced a recovery event with the measured downtime.
  - Monitoring errors are excluded from availability.
  - Gaps are detected separately from downtime.
- The system collector (CPU, memory, disk, I/O, network) and host interface traffic from
  `/proc/net/dev`.
- SNMP v2c and v3 (SHA/AES) against a local **net-snmp** agent: system info and the IF-MIB interface table.
  A wrong key gave "Wrong SNMP PDU digest".
- Notifications: **email** (to a local SMTP server) and **webhook** (to a local HTTP receiver) were
  delivered for a real outage trigger and its resolution, through the outbox, and visible in delivery
  history.
- The Docker Compose stack:
  - db, api, worker, web and docker-proxy all started.
  - Migrations ran on start, and the admin password was generated and logged.
  - api and worker ran as uid 10001 with only `CAP_NET_RAW`, read-only rootfs.
  - A raw ARP sweep and duplicate-IP confirmation worked **inside the hardened containers**.
  - The Docker page worked through the read-only socket proxy.
  - nginx served the SPA and proxied the API with security headers.
- Every frontend page was rendered in Chromium (Playwright), and the diagnostics were exercised from the
  browser.

**Verified with limits:**

- The build sandbox blocks Debian package mirrors, so the backend image's `apt-get install` layer (ping,
  traceroute, nmap, iproute2, ethtool) was not executed there. The stack was tested with an otherwise
  identical image built without those packages. NexTrace degraded correctly in that image: tools were
  reported as missing, ICMP checks became monitoring errors, and interface detection fell back to psutil.
  The frontend image was built from its Dockerfile unchanged.
- In the sandbox, `/` is a private mount, so the `/:/host/root:ro,rslave` mount was replaced with an
  override during the compose test (see section 4).
- Flow collection was tested with hand-built NetFlow v5 and sFlow v5 packets sent to the collector, not
  with a real exporter. NetFlow v9/IPFIX template parsing is covered by unit tests.
- MTR, live ping, path MTU, HTTP/TLS/SSH checks, the neighbor table, Wi-Fi status (a host without Wi-Fi)
  and listening ports were exercised locally. Wi-Fi details with a real wireless card were not.
- External ICMP and DNS were blocked in the sandbox. Ping, traceroute and DNS were verified against local
  targets only.

**LAN discovery update (migration 0003), verified in the build sandbox:**

- 112 backend tests pass (24 new): unmanaged switch registration, no SNMP/ICMP/alerts for inventory-only
  devices, the reported MAC move (`f4:8c:50:2b:41:ca` from .6 to .13 records `ip_changed`, keeps history,
  creates no duplicate), reassignment, duplicate IPs, offline thresholds, duplicate-scan prevention,
  manual links (dashed/solid), randomized MACs, DHCP/LLDP frame parsing, the BPF listener on `lo`, and
  Docker bridge detection.
- Migration 0003 was applied to a 0002 database that already held data; existing rows were preserved.
- A real ARP scan on the sandbox interface created devices; the diagnostics report was correct.

**Not verified for the LAN discovery update:** a real D-Link DGS-1024D, a real home LAN behind an Airtel
router, passive DHCP/LLDP capture on a real network, and the rebuilt Docker images on a real host.

**Endpoint agents, DHCP import and production tooling (migrations 0004–0005), verified in the build sandbox:**

- 146 backend tests pass, plus the Go agent tests (Linux) and `go vet` for Windows.
- Migrations 0004 and 0005 upgrade, downgrade to 0003 and upgrade again on a database with data.
- A real Linux agent enrolled over HTTPS with a private CA, reported interface, category and per-process
  data, buffered through an API outage, resumed after restart, rotated and was revoked (see
  docs/ENDPOINT_AGENT.md for the full list). The Endpoint Agents page and every Bandwidth tab were rendered
  in Chromium against that live data.
- The bundled nginx with a certificate from `scripts/make-tls-cert.sh`: HTTPS with HTTP/2 and HSTS; an agent
  connecting from a LAN address over plain HTTP was refused (403) and enrolled over HTTPS.
- Signed updates: 1.0.0 verified a manifest signed by `nextrace-release`, staged 1.0.1, exited with 75 and
  came back as 1.0.1. A modified artifact fails verification.
- `.deb` built with `dpkg-deb`, MSI built with `wixl` (service, upgrade and registry tables inspected).
- Backup and restore with `scripts/nextrace.sh` against the real `postgres:16-alpine` container,
  including the day-partitioned tables.
- **Load test, 50 simulated agents** (`scripts/loadtest_agents.py`, synthetic data on a test database,
  one uvicorn process): 50 concurrent enrollments in 1.0 s; 3 minutes at the real cadence with 0 errors
  (telemetry p50 35 ms / p95 161 ms, heartbeat p50 24 ms / p95 113 ms); a reconnect storm of 50 agents each
  uploading 120 buffered samples at once finished in 11 s with 0 errors; all 7,668 stored samples
  reconciled exactly (categories = interface total); the rollup of all 50 agents took 0.7 s; the API used
  20 s of CPU over the run.

**Not verified for this release:** the Windows agent, MSI install/upgrade and Authenticode signing on real
Windows; eBPF attach on a production kernel; the `.deb` on a real systemd host; 50 real endpoints; the
Airtel router's DHCP table format (the importer accepts tables copied from a browser and CSV, tested with
representative samples); the rebuilt Docker images (the sandbox's Docker cannot reach Debian mirrors).

**Not verified against real hardware:**

- Topology links from real LLDP, CDP and forwarding tables, VLAN tables (Q-BRIDGE / Cisco VTP) and
  Cisco CPU/memory MIBs. On the lab, the topology showed the gateway and subnet-inferred links only.
- The updated backend image (adds `mtr-tiny`, `iw` and the extra file capabilities) was not rebuilt in
  the sandbox, so `nmap -O` with a file capability inside the hardened container is untested.
- MAC forwarding tables (BRIDGE / Q-BRIDGE MIB), LLDP and CDP neighbor parsing, ENTITY-MIB serials, and
  SNMP interface counters at real traffic levels. The code follows the standard MIBs, but net-snmp on a
  Linux host does not populate bridge or neighbor tables, so these paths have only been exercised for
  "no data" handling.
- Telegram delivery: the Telegram API was not reachable from the sandbox. The request format follows the
  Bot API `sendMessage` method.
- Long-term behavior (30-day charts on hourly rollups, retention cleanup at scale) is covered by the code
  paths and tests on small data, not by weeks of real data.
