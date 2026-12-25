# NexTrace endpoint agent

The endpoint agent is a small Go service for Windows and Linux. It measures the computer's own network
traffic and reports it to NexTrace over HTTPS. It is the only source of per-device and per-application
bandwidth in NexTrace: nothing is estimated from router totals, and the Airtel router and the unmanaged
D-Link switch are not assumed to export anything.

## What it measures

| Data | Windows | Linux |
| --- | --- | --- |
| Interface byte/packet counters | `GetIfTable2` (64-bit counters) | `/proc/net/dev`, `/sys/class/net` |
| Interface type, speed, MAC, addresses | IP Helper API | sysfs + netlink |
| Internet / LAN / VPN classification | `GetBestRoute2` per destination | netlink `RTM_GETROUTE` per destination |
| Per-application bytes (TCP) | `GetPerTcpConnectionEStats` (Data stats) | eBPF (fentry, kprobe fallback) or `sock_diag` `tcp_info` |
| Per-application bytes (UDP) | not attributed, counted as *unattributed* | eBPF only; otherwise *unattributed* |
| Process name / path | `QueryFullProcessImageName` | `/proc/<pid>/exe`, `comm` |

Counter deltas are computed on the agent: the first reading is a baseline only, 32-bit wraps are handled,
counter resets (reboot, driver reload) start a new baseline instead of producing a spike, and implausible
jumps (more than twice the link speed) are dropped and counted in the agent's health.

### Measurement boundary

* **Totals** are the sum of *counted* interfaces: physical uplinks (Ethernet, Wi-Fi, cellular).
* Loopback, virtual (Docker, Hyper-V, VirtualBox, WSL) and VPN tunnel interfaces are not counted in totals.
* VPN traffic is measured on the tunnel interface and shown as its own category. The encrypted outer packets
  that leave through the physical uplink are counted once, in the total, and classified as VPN by the agent.
* Internet + LAN + VPN + multicast + unclassified = total for every interval. Localhost is reported
  separately and is never part of the total.
* Application bytes are a separate view. They are never added to totals. Bytes the agent saw on an
  interface but could not attribute to a process appear as `(unattributed)`.

### Classification

For each remote address the agent asks the operating system which route it would use:

* no gateway, destination on a directly connected subnet → **LAN**
* route through a VPN/tunnel interface → **VPN**
* route through the default gateway to a public address → **Internet**
* multicast/broadcast → **multicast**; loopback → **localhost**
* anything else (including traffic the agent cannot map to a destination) → **unclassified**

Extra on-site subnets (other VLANs reached through a router) can be listed in
**Settings → Endpoint agents → Extra LAN subnets**.

### What it never does

* It never collects browsing history, URLs, DNS queries, keystrokes, screenshots, clipboard or file contents.
* It accepts no inbound connections and runs no commands sent by the server. The only server "directives" are:
  new collection settings, rotate your credential, and "a signed update is available" (which the agent verifies itself).
* It installs no kernel driver. On Linux, eBPF programs are loaded only when the kernel allows it with the
  capabilities listed below; otherwise the agent falls back to `sock_diag`.

## Security model

* **Enrollment**: an administrator creates a one-time token (Endpoint Agents → Enrollment tokens). Tokens expire
  (default 24 h), are single-use unless you set a higher limit for a bulk rollout, and only their SHA-256 is stored.
* **Credential**: on enrollment the server issues a per-agent credential. The server stores only a keyed hash.
  On Windows the agent stores it encrypted with DPAPI (machine scope); on Linux in `/var/lib/nextrace-agent`
  (mode 0700, owned by the service user).
* **Transport**: HTTPS only (TLS 1.2+). The agent verifies the server certificate against the system store or a
  CA file (`--ca-file`, MSI `CA_FILE`), and can additionally pin the server key (`--pin-sha256`). The server
  refuses agent traffic that did not arrive over HTTPS (Settings → Endpoint agents → Require HTTPS); plain HTTP
  is accepted only from the local host, for testing.
* **Rotation**: credentials rotate automatically every 30 days (configurable) or on demand (agent page →
  Rotate credential). The previous credential stays valid for 15 minutes so in-flight uploads are not lost.
* **Revocation**: Revoke on the agent page. The credential stops working immediately; the agent receives
  `403 revoked`, stops, and does not restart. Its history is kept. Delete removes a revoked agent's record.
* **Replay / duplicates**: every upload carries a batch id; sample rows have natural primary keys, so a batch that
  is retried after a timeout is stored once.

## Installing

### 1. Give NexTrace an HTTPS listener

Agents only talk HTTPS. The bundled web container serves HTTPS on `NEXTRACE_HTTPS_PORT` (8443) as soon as a
certificate is present:

```bash
scripts/make-tls-cert.sh <nextrace-host-ip-or-name>     # creates deploy/tls/{ca.pem,fullchain.pem,privkey.pem}
scripts/nextrace.sh prod up                              # or: docker compose up -d
```

Copy `deploy/tls/ca.pem` (never `ca.key`) to the endpoints, or use a certificate from your organisation's CA,
in which case agents need no CA file.

### 2. Create an enrollment token

Endpoint Agents → Enrollment tokens → New token. Copy it: it is shown once.

### 3a. Windows

```bat
msiexec /i NexTraceAgentSetup-x64.msi /qn SERVER_URL="https://<nextrace-host>:8443" ENROLLMENT_TOKEN="ntenr_..." CA_FILE="C:\ProgramData\NexTrace\ca.pem"
```

The MSI installs `C:\Program Files\NexTrace\Agent\nextrace-agent.exe`, registers the **NexTraceAgent** service
(LocalSystem, automatic start) and writes the settings to `HKLM\SOFTWARE\NexTrace\Agent`. The service enrolls
on first start and deletes the token value immediately. `ENROLLMENT_TOKEN` is marked hidden so it does not
appear in the MSI log. Logs: `C:\ProgramData\NexTrace\Agent\agent.log`. Uninstall from *Apps* or
`msiexec /x NexTraceAgentSetup-x64.msi /qn`.

For a domain rollout, assign the MSI through Group Policy or Intune with the same properties, and a token
created with *Maximum enrollments* set to the number of machines.

### 3b. Debian / Ubuntu

```bash
sudo NEXTRACE_SERVER_URL=https://<nextrace-host>:8443 NEXTRACE_ENROLLMENT_TOKEN=ntenr_... \
     NEXTRACE_CA_FILE=/usr/local/share/ca-certificates/nextrace-ca.crt \
     apt install ./nextrace-agent_1.0.0_amd64.deb
```

or install first and enroll by hand:

```bash
sudo apt install ./nextrace-agent_1.0.0_amd64.deb
sudo nextrace-agent enroll --server https://<nextrace-host>:8443 --token ntenr_... --ca-file /path/ca.pem --state-dir /var/lib/nextrace-agent
sudo systemctl enable --now nextrace-agent
```

The service runs as the system user `nextrace-agent` with only these capabilities:

| Capability | Why |
| --- | --- |
| `CAP_SYS_PTRACE`, `CAP_DAC_READ_SEARCH` | map sockets to processes through `/proc/<pid>/fd` and read other users' process paths |
| `CAP_BPF`, `CAP_PERFMON` | optional eBPF accounting (TCP and UDP per process); without them the agent uses `sock_diag` |

The unit also sets `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, private `/tmp` and devices, an
address-family allow-list, `CPUQuota=20%` and `MemoryMax=192M`. Status: `nextrace-agent status --state-dir
/var/lib/nextrace-agent`; logs: `journalctl -u nextrace-agent`. `apt purge nextrace-agent` removes the identity
and buffered data.

## Offline buffering

When the server cannot be reached the agent keeps samples in a bounded on-disk queue (default 64 MB, setting
*Offline buffer per agent*). Batches are sent oldest first when the server is back; nothing is lost until the
buffer is full, and then the oldest batches are dropped and counted (`buffer_dropped` in the agent's health).
After a restart on the same boot the agent resumes from its saved counters, so the gap is measured, not lost.

## Collection intervals

Defaults (Settings → Endpoint agents; per-agent overrides through the API):

| Item | Default |
| --- | --- |
| Interface counters | 5 s |
| Application sampling | 5 s |
| Heartbeat | 30 s |
| Inventory (interfaces, routes) | 300 s |
| Process name cache refresh | 60 s |
| Upload while active / idle | 30 s / 120 s (idle = below 8 kbit/s) |

## Updates

Updates are off by default (Settings → Endpoint agents → Offer signed agent updates).

1. Create a release key once, on an offline machine: `nextrace-release keygen --out keys/`. Keep
   `keys/release.key` offline and backed up.
2. Build with the public key compiled in: `VERSION=1.0.1 RELEASE_PUB=keys/release.pub agent/packaging/build.sh`.
   The DEB also installs it as `/etc/nextrace-agent/update-keys`.
3. Sign Windows binaries and the MSI with your Authenticode certificate
   (`agent/packaging/windows/build-msi.ps1 -CertThumbprint ...`).
4. Sign the release: `nextrace-release manifest --version 1.0.1 --dir agent/dist --key keys/release.key --out agent-releases/1.0.1`
   and check it with `nextrace-release verify --dir agent-releases/1.0.1 --pub keys/release.pub`.
5. `agent-releases/` is mounted read-only into NexTrace. Enable updates; leave *Target version* empty for the
   newest signed release or pin one. A single agent can be pinned through its `target_version`.

The agent downloads only files listed in a manifest signed by a key it already trusts, checks size and SHA-256,
refuses downgrades, and on Linux restarts into the new binary (exit code 75, systemd restarts the unit). If the
new version fails to start three times, the agent goes back to the installed version. On Windows the agent
verifies and stages the update; apply it by deploying the signed MSI (automatic MSI apply is not implemented).
The NexTrace server never holds the signing key, so a compromised server cannot push code to agents.

## Device inventory and identity

Each agent links to one Device Inventory record:

1. the device it is already linked to;
2. the device of an earlier, revoked agent on the same machine (reinstall);
3. a device with the agent's verified MAC (randomized/locally administered MACs are never used for identity);
4. an IP-only record created by discovery at the agent's address (upgraded with the MAC);
5. otherwise a new device (origin *agent*, not polled).

If another active agent already claims that device (for example a cloned disk image) the new agent is not
linked automatically, and an `identity_conflict` event is recorded. Link it by hand on the agent page.
IP changes reported by an agent are added to IP History (`ip_changed`, source *agent*); history is never
overwritten.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| `enrollment failed: ... certificate signed by unknown authority` | pass `--ca-file` / `CA_FILE` with NexTrace's CA, or use a publicly trusted certificate |
| `403 HTTPS is required` | the agent reached the plain-HTTP port; use `https://<host>:8443` |
| `401 Enrollment token is used / expired` | create a new token |
| Agent shows *Offline* | heartbeat older than *Mark agent offline after*; check the service and the agent log, then *Diagnostics* on the Endpoint Agents page |
| App capture says `sock_diag (eBPF unavailable ...)` | normal on kernels without BTF or when `CAP_BPF`/`CAP_PERFMON` are missing; TCP is still attributed, UDP goes to *unattributed* |
| Large *(unattributed)* share | short-lived connections (shorter than the sampling interval), UDP without eBPF, or kernel traffic |
| Agent stopped and won't start | it was revoked: `nextrace-agent status` shows `revoked: true`. Enroll again with a new token |

## Verification status

Verified while building (Linux sandbox, kernel 6.18, PostgreSQL 16):

* enrollment over HTTPS with a private CA; token single use; untrusted certificate refused;
* plain HTTP from a LAN address refused with 403 through the bundled nginx; HTTPS through nginx accepted;
* interface counters, route-based classification and reconciliation (internet + lan + vpn + multicast + unclassified = total);
* per-process TCP attribution through `sock_diag` (curl, uvicorn, postgres attributed with their paths);
* the eBPF programs pass the kernel verifier; attaching was not possible in the sandbox (no kprobe events, fentry not permitted), so the fallback path was exercised;
* buffering through an API outage with no gaps; restart resume from saved counters;
* credential rotation and revocation; revoked agent exits and stays stopped;
* signed update 1.0.0 → 1.0.1 end to end (verified, staged, restarted); tampered artifacts are rejected by `nextrace-release verify` and by the agent;
* DEB built with `dpkg-deb` and MSI built with `wixl` (tables inspected).

Not verified (needs real hardware or infrastructure):

* the Windows agent on a real Windows machine (it is cross-compiled and vetted; the IP Helper/EStats calls and DPAPI have not run on Windows);
* MSI installation, service start and upgrade on Windows; Authenticode signing;
* eBPF attach on a production kernel (Ubuntu 22.04/24.04 with BTF should support fentry);
* the DEB on a real Debian/Ubuntu host with systemd;
* 50 real endpoints on the LAN (a 50-agent simulation against the API was run instead, see DEPLOYMENT.md).
