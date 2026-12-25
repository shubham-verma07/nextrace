# NexTrace

Self-hosted network monitoring, IP address management (IPAM), system monitoring and diagnostics for a
LAN. NexTrace measures what it can actually observe on your network and says so plainly when it cannot.
It never fills gaps with invented numbers.

```bash
git clone <this repository> nextrace
cd nextrace
docker compose up -d --build
docker compose logs api | grep "initial admin"   # generated admin password (first start only)
```

Open `http://<host>:8080` and sign in as `admin`. For separate development and production instances, HTTPS for
endpoint agents, and backups, use `scripts/nextrace.sh dev|prod ...` (see docs/DEPLOYMENT.md §8–9). To choose your own secrets, run
`scripts/generate-env.sh` (or copy `.env.example` to `.env`) before the first start. Full instructions,
including Linux permissions, host monitoring and SNMP requirements, are in
[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

## What it does

| Module | What you get |
| --- | --- |
| **Overview** | Device health, open alerts, subnet utilization, gateway latency, heartbeat trends, worker health. |
| **IPAM** | Subnets (auto-detected or manual), every IP with status, MAC, vendor, hostname and source. You can reserve and assign addresses, see per-IP change history, IP conflicts and the full address plan with free addresses. CSV export. DHCP client lists from routers without an API (such as Airtel Xstream) can be pasted in as hints; no router login or scraping. |
| **Discovery** | Scans private ranges with a raw-socket ARP sweep, ICMP, `nmap -sn`, TCP probes, reverse DNS, mDNS, SNMP sysDescr and DHCP lease files. Passive DHCP/LLDP listening, automatic incremental and full scans, Scan now, a diagnostics report (host networking, LAN interface, capabilities). Devices are identified by MAC first; IP moves are recorded as `ip_changed` with full IP history. Results are merged into IPAM. Progress and cancel are supported, and you can import hosts as devices or schedule scans per subnet. |
| **Devices** | Inventory with filters (status, type, OS, vendor, subnet, tag, unknown, new, not seen, excluded, plus quick filters for online, offline, routers, switches, servers, workstations, printers, wireless, unmanaged and inventory-only), unmanaged / inventory-only devices (IP and MAC optional, no SNMP, heartbeat or offline alerts), manual attachment to unmanaged switches, configurable columns, bulk port scans and filtered CSV export. Each device has tabs for Overview, Network health (with live ping), Ports & services, Interfaces, Traffic, System information, DNS & network, SNMP and History. |
| **Fingerprinting** | Device type and OS from independent evidence (gateway route, SNMP sysDescr/sysObjectID, MAC vendor, hostname, open ports, service banners, TTL, nmap OS match). Every result carries a confidence and its sources; below 60% the device stays *Unknown*. An OS version is shown only when SNMP, the host's os-release or nmap at ≥95% states it. Manual types can be locked. |
| **Topology** | Interactive map (zoom, pan, search, filters, subnet/VLAN/type grouping, PNG/JSON export). *Confirmed* links come only from LLDP, CDP or a switch port that learned exactly one MAC; *inferred* links (shared switch port, default route, same subnet) are drawn dashed. ARP is never treated as a physical link. Click any node or link to see its evidence. |
| **Ports & Services** | TCP connect scans run by the worker (common, extended, full or custom ports) with banner, HTTP and TLS probes and nmap version detection. Per-host baseline, change history, new-port and unexpected-service alerts, certificate expiry alerts and scheduled scans per device. |
| **Security & Exposure** | New, unknown, unapproved and disappeared devices, MAC and IP changes, conflicts, risky services, ports outside the baseline and expiring certificates, with an approval queue. |
| **DNS Intelligence** | Monitored DNS servers (availability and response time per server), failure history, the host's resolver configuration and hosts file, and DNS compare / all-record lookups. |
| **Heartbeat & Availability** | ICMP, TCP, HTTP and HTTPS checks with failure and recovery thresholds, outages and availability. The interactive history runs from 15 m to 30 d plus custom ranges, with zoom, pan, live mode, outage, recovery and high-latency markers, and monitoring gaps drawn separately from downtime. |
| **Endpoint Agents** | Lightweight Go agents for Windows (MSI) and Linux (DEB) that measure each computer's own traffic: interface counters, Internet / LAN / VPN classification from the OS routing table, and per-application bytes (Windows TCP EStats, Linux eBPF or `sock_diag`). Outbound HTTPS only, one-time enrollment tokens, credential rotation and revocation, offline buffering, Ed25519-signed updates, no remote commands, no browsing or personal content. Management page with tokens, installers, diagnostics and per-agent events. See [docs/ENDPOINT_AGENT.md](docs/ENDPOINT_AGENT.md). |
| **Bandwidth** | Tabs for Overview, Interfaces, Devices, Applications, Internet, LAN, VPN, Flows and Reports. Per-device, per-application and Internet/LAN/VPN figures come only from endpoint agents (never estimated from router totals; categories always add up to the measured total). Per-interface traffic from real counters (host `/proc/net/dev` or SNMP IF-MIB 64-bit counters). Shows utilization, errors and drops, handles counter wraps and resets, compares interfaces and raises alerts. A built-in NetFlow v5/v9, IPFIX and sFlow v5 collector (off by default) adds per-host traffic, top talkers and conversations for traffic that passes an exporting device. |
| **Routers & Switches** | SNMP v2c and v3 (authPriv recommended). Dashboard with gateway details, SNMP health, down ports, busiest and erroring ports. Per device: CPU and memory (HOST-RESOURCES, UCD or Cisco MIBs) with history, port map with connected hosts from the forwarding table, VLANs (Q-BRIDGE or Cisco VTP), interfaces, MAC table and LLDP/CDP neighbors. |
| **System & Network Utilities** | 17 pages: system overview, CPU & memory, disk & storage, interfaces, connections, network configuration, routing table, ARP & neighbor intelligence (history, MAC changes, compare with an earlier time), listening ports, read-only Wi-Fi status, DNS, ping, traceroute, TCP port check, subnet calculator, processes and a read-only Docker view. |
| **Diagnostic Tools** | Ping, continuous ping (streamed), traceroute (IPv4/IPv6), MTR, path MTU, TCP port, HTTP/HTTPS with redirect chain, SSL/TLS certificate check, SSH banner check, SNMP diagnostic, DNS lookup, DNS server compare, subnet calculator, IP conflict diagnostic and Wake-on-LAN. |
| **Events / Alerts** | Event log with filters. Alerts are deduplicated, have per-rule cooldowns and thresholds, and support acknowledge and resolve. Notifications go by email (SMTP), Telegram or webhook through a retrying outbox with delivery history. |
| **Analytics / Reports** | Latency, loss, outage, traffic and resource trends, an availability ranking, and device and interface comparison. Inventory, security, IPAM and DNS dashboards with CSV. 23 reports with preview and CSV/JSON download. |
| **Settings** | Monitoring intervals, retention, discovery, diagnostics, port scanning and flow collection policy, security, users and roles, audit log, and runtime capability checks. |

NexTrace is a standalone project with no integration with other systems.

## Data honesty rules (enforced in code)

- **No fabricated traffic.** Per-device traffic exists only where real interface counters exist
  (the monitoring host, or SNMP devices). It is never derived from ping, ARP or aggregate statistics.
- **No response is not the same as available.** An IP that does not answer is never marked *available*.
  A host seen before becomes *offline* only after N missed scans. Free addresses are only reported when the
  last scan of that subnet included a working ARP sweep, because ICMP silence proves nothing.
- **Worker failures are not device failures.** A check that fails because of NexTrace itself (for example a
  missing binary or a socket error) is stored as `error`. It is excluded from availability and never
  changes device state. If the worker stops, a *monitoring worker failure* alert is raised and charts
  show a gap, not downtime.
- **No invented hardware health.** Temperatures, SMART and RAID are shown only when the kernel exposes
  them. Otherwise the UI says they are unavailable and why.
- **Duplicate IPs need evidence.** *Confirmed* means two or more different MACs answered ARP for the same
  IP in the same sweep. A MAC flip between scans is only recorded as *suspected*.
- **Unknown stays unknown.** A device type is assigned only when combined evidence reaches 60%
  confidence, and every classification lists the signals behind it. OS versions are never guessed from
  TTL or vendor.
- **Unmanaged switches are not guessed.** Devices behind an unmanaged switch are attached by the user; such links stay *inferred* until marked verified, and ports are never invented.
- **Topology needs evidence.** A link is *confirmed* only by LLDP, CDP or a switch port that learned a
  single MAC. Everything else is labelled *inferred* and drawn dashed. ARP never creates a link.
- **Flows, not guesses.** Per-host traffic appears only from NetFlow/IPFIX/sFlow records or a device's
  own SNMP counters. Sampled flows are scaled by the exporter's declared sampling rate.

## Architecture

```
            browser
               │  :8080
        ┌──────▼──────┐   static SPA + /api reverse proxy (nginx, host network)
        │     web     │
        └──────┬──────┘
               │ 127.0.0.1:8000
        ┌──────▼──────┐   FastAPI: REST API, auth/RBAC, diagnostics (validated argv only)
        │     api     │──────────────┐
        └──────┬──────┘              │ 127.0.0.1:23750 (read-only)
               │                ┌────▼─────────┐
        ┌──────▼──────┐         │ docker-proxy │  only GET containers/info; no writes
        │  PostgreSQL │         └──────────────┘
        └──────▲──────┘
               │
        ┌──────┴──────┐   asyncio worker: heartbeat, system metrics, host interfaces, SNMP poller,
        │   worker    │   discovery + port-scan runners and schedulers, neighbor table, topology,
        └─────────────┘   DNS monitor, TLS expiry, flow collector (UDP), notification outbox, rollups,
                          retention
```

- **Backend:** Python 3.13, FastAPI, SQLAlchemy 2 (async, asyncpg), Alembic, psutil, pysnmp 7,
  dnspython, cryptography (Fernet), bcrypt, httpx.
- **Frontend:** React 19, TypeScript, Vite, Tailwind CSS v4, ECharts 6, lucide icons. Dark theme by
  default, with a light theme.
- **Database:** PostgreSQL 16. Raw samples are kept for a configurable period and rolled up hourly for
  long ranges (`date_bin` bucketing). Hourly rollups are kept for a year by default.
- **Worker:** one asyncio process. Each job records its health in `worker_status`, which the API watches.

### Project layout

```
backend/
  app/api/          REST routers (auth, ipam, discovery, devices, bandwidth+snmp, diagnostics,
                    system, events_alerts, dashboard, analytics+reports, settings)
  app/services/     monitoring logic: arpscan, discovery, fingerprint, portscan, heartbeat, snmp,
                    collectors, topology, neighbors, dnsmon, flows, wifi, diagnostics, netinfo,
                    sysinfo, alerting, retention, validation, proc (safe subprocess runner)
  app/worker/       background worker entry point (python -m app.worker.main)
  alembic/          database migrations
  tests/            pytest suite (unit + PostgreSQL integration + API)
frontend/
  src/pages/        one file per module; utilities/ holds the 17 utility pages
  src/components/   UI kit, charts (TimeChart), time-range picker, heartbeat history
  src/tools/        diagnostic tool components shared by Diagnostics and Utilities
  deploy/           nginx template and security headers
docker-compose.yml  db, api, worker, web, docker-proxy
docs/DEPLOYMENT.md  installation, permissions, networking, SNMP, host monitoring, upgrades
```

## Security

- **Authentication:** bcrypt passwords, account lockout after repeated failures, and server-side sessions
  (only a hash of the token is stored) in an `httpOnly`, `SameSite=Strict` cookie. Set
  `NEXTRACE_COOKIE_SECURE=true` behind HTTPS.
- **CSRF:** cookie-authenticated mutations must send `X-Requested-With: nextrace`, which browsers will not
  attach cross-site.
- **Roles:**
  - *viewer*: read-only.
  - *operator*: diagnostics, scans, devices, alert acknowledgement.
  - *admin*: settings, credentials, users, channels, processes, Docker inspect.
- **Secrets:** SNMP communities and keys and notification secrets are encrypted at rest with Fernet (the
  key is derived from `NEXTRACE_SECRET_KEY`). They are never returned by the API: stored credentials only
  report `has_auth_key: true`, and channel secrets come back as `********`. Delivery errors are redacted
  before storage, and the `SNMPAuth` repr hides keys.
- **No shell, ever.** Diagnostics call a fixed allow-list of binaries (`ping`, `traceroute`, `tracepath`,
  `ip`, `ss`, `nmap`, `mtr`, `ethtool`, `iw`, `nmcli`, `avahi-resolve-address`) with an argv list, never a shell. Every target is validated as an IP address or
  RFC-1123 hostname. Values starting with `-` are rejected, and so are multicast, unspecified and
  broadcast addresses. Counts, hops and timeouts are bounded.
- **Network policy:**
  - Discovery is limited to private ranges unless an admin enables public scanning.
  - Port scans are TCP connect scans only (no SYN, UDP, exploit or brute-force probes). Targets must be
    inside an IPAM subnet unless an admin widens the scope; public targets and nmap OS detection are
    off by default. Concurrency, rate and timeouts are capped.
  - Wake-on-LAN only sends to the limited broadcast or a local/IPAM subnet broadcast, and is audited.
  - SNMP probes are always private-only.
  - Diagnostics against public targets can be switched off.
  - Per-user rate limits apply to logins, scans and diagnostics.
- **Audit log:** logins, settings changes, credential changes, scans, SNMP probes and user changes are
  recorded with the source IP. Secrets are never written to it.
- **Containers:**
  - API and worker run as uid 10001.
  - All capabilities are dropped except `NET_RAW`, which is granted to the Python interpreter, `ping`,
    `mtr-packet` and `nmap` as file capabilities.
  - The root filesystem is read-only and nothing runs privileged.
  - The Docker socket is never mounted into NexTrace. A socket proxy allows only read endpoints, on
    loopback.

## Development

```bash
# backend (needs PostgreSQL; set NEXTRACE_DATABASE_URL)
cd backend && pip install -r requirements-dev.txt
alembic upgrade head
uvicorn app.main:app --reload          # API on :8000, docs at /api/docs
python -m app.worker.main              # worker (needs CAP_NET_RAW or root for raw ARP/ICMP)

# frontend
cd frontend && npm ci && npm run dev   # http://localhost:5173, proxies /api to :8000

# tests
cd backend && python -m pytest         # DB tests use NEXTRACE_TEST_DATABASE_URL (default nextrace_test)
```

## Verification status

See the *Verification* section of [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md#verification) for exactly what
was tested live, what was tested against simulators, and what has not been tested against real
hardware.
