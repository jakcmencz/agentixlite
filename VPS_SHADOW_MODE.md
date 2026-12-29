# VPS Shadow Mode Runbook (v0.8.4)

This runbook is for the first real-host validation of Agentix Lite Sentinel.
It is intentionally boring: deploy, observe, measure, do not tune detection rules during the first observation window.

> Status: no real-VPS run has been recorded for v0.8.4. Current verification consists of local tests and builds; no real-host measurements are claimed.

## v0.8.4 quick path

1. Dedicated Debian/Ubuntu VPS (see [Host baseline](#host-baseline)). Keep `enforcement_enabled = false` in `config.toml`.
2. Install: `sudo bash deploy/setup.sh`. This enables `agentix-observe.timer`, which every 15 minutes appends one read-only sample to `/var/lib/agentix/observe/shadow-YYYYMMDD.jsonl`. Skip it with `AGENTIX_OBSERVE_ENABLED=false`.
3. Verify (see [Verify Shadow Mode](#verify-shadow-mode)) and check both MCP interfaces stay local:
   ```bash
   curl -fsS http://127.0.0.1:8765/health          # Go gateway, loopback only
   sudo ss -ltnp | grep 8765                         # must show 127.0.0.1:8765, never 0.0.0.0
   sudo agentix --config /opt/agentix/config.toml mcp </dev/null   # Python STDIO server starts and exits on EOF
   ```
4. Take a manual sample to confirm the collector works:
   ```bash
   sudo -u agentix /opt/agentix/.venv/bin/python /opt/agentix/tools/shadow_observe.py sample --stdout
   ```
5. After 24 hours (observation gate) and after 7 days (evidence gate):
   ```bash
   sudo -u agentix /opt/agentix/.venv/bin/python /opt/agentix/tools/shadow_observe.py summarize > shadow-summary.json
   ```
   `gates.observation_24h_covered` / `gates.evidence_7d_covered` only mean the samples cover the window without gaps over 2 h and enforcement stayed off. Everything listed in `anomalies` (restarts, non-running runtime, shedding, ingress drops, storage pressure, MCP health failures) must be explained before the run counts as evidence.
6. Review candidate bans by hand against the reverse-proxy/application logs (false positives, CDN/proxy IP mismatch). The tool cannot do this part.

What a sample records: runtime state and counters from `/run/agentix/status.json`, ingress drops, firewall queue/shed/applied, checkpoint counters, DB and WAL file sizes, `systemctl show` (state, restarts, MemoryCurrent, CPU time, RSS of MainPID) for every Agentix unit, host load/MemAvailable, and loopback MCP health latency. It does not open SQLite, call nftables, or change configuration.

Do not enable automatic enforcement merely because the service stayed alive.

## Historical: v0.7.3 runbook


## v0.7.3 preflight checks

Before enabling any enforcement, verify: 

```bash
agentix status
systemctl status agentix --no-pager
systemctl show agentix -p Type -p WatchdogUSec -p MemoryCurrent -p MemoryMax
ls -la /run/agentix/honey /run/agentix/host
```

The Honey container should see only `/sockets/events.sock` and `/sockets/critical.sock`. It should not have the host-critical socket path. Because the host mounts the directory rather than individual socket files, restarting Agentix must recreate the socket files without requiring a Honey container recreation.

`agentix status` should show the daemon-owned runtime snapshot, including listener health, WAL guard checks, ghost admission counters, and firewall outstanding work.

## Host baseline

Recommended first host:

- Debian/Ubuntu with Python 3.12+
- a dedicated small VPS, not a host carrying unrelated production workloads
- systemd
- nftables
- Docker Engine with the Compose plugin
- at least 512 MiB RAM; 1 GiB gives more operational headroom

The local v0.7.3 benchmark observed about 127 MiB process RSS. `MemoryHigh=160M` and `MemoryMax=180M` are therefore used as the first systemd profile. These limits must be re-evaluated from real-host measurements.

## Install

```bash
sudo bash deploy/setup.sh
```

If the host's default `python3` is older than 3.12 and a supported interpreter is installed separately:

```bash
sudo PYTHON_BIN=python3.12 bash deploy/setup.sh
```

The installer exits instead of silently creating an incompatible virtual environment.

## Verify Shadow Mode

```bash
agentix status
sudo systemctl status agentix agentix-nft agentix-honeypot-port --no-pager
curl -fsS http://127.0.0.1:8080/health
sudo nft list table inet agentix
```

The status output must report `enforcement: shadow`.

## Reverse proxy rule

If a reverse proxy is placed in front of Honey API, only trust its network in `AGENTIX_TRUSTED_PROXY_CIDRS`.
The application walks `X-Forwarded-For` from right to left and skips trusted proxy hops, so a client-supplied leftmost address cannot become the source IP merely because the proxy appends to the header.

For a single Nginx proxy, prefer an explicit overwrite:

```nginx
proxy_set_header X-Forwarded-For $remote_addr;
proxy_set_header X-Real-IP $remote_addr;
```

Set the Honey container variable to the actual proxy CIDR, for example:

```yaml
environment:
  AGENTIX_TRUSTED_PROXY_CIDRS: "127.0.0.1/32"
```

Do not copy this CIDR blindly. Use the real source address or subnet seen by the container.

## Seven-day observation

Collect daily reports and record:

```text
actors
 ghosts
database bytes including WAL
WAL bytes
ghost restore cap / prefix setting
storage_shed
events_dropped
firewall_shed
firewall applied
checkpoint busy / no-progress / truncate counts / backoff
process RSS
CPU
service restarts
```

Do not enable automatic enforcement during this observation window.

## What would count as useful evidence

Useful evidence is a measured time series from the actual VPS: memory, CPU, database footprint, WAL behavior, ghost retention, cross-address IPv6 false-positive checks, false positives, restart behavior, and real traffic volume.

A stable synthetic benchmark is not a substitute for this data.

## What remains outside this runbook

This document does not claim DDoS resistance, carrier-grade behavior, or production security certification. Real network traffic can expose failure modes that synthetic tests do not reproduce.


## v0.7.1 WAL guard observations
During the first host run, record `wal_guard_checks`, `wal_guard_last_frames`, `wal_guard_last_bytes`, and `wal_guard_interval_writes` alongside physical `wal_bytes`. The frame estimate is SQLite state; `wal_bytes` is the physical file footprint. They are intentionally different measurements.


### v0.7.1 note

Keep `decay_mode = "linear"` for the first compatibility-focused Shadow Mode run. If testing exponential decay, switch it deliberately and compare the same 24h/48h/7d metrics. The experimental mmap ring is not required for deployment.


## v0.7.3 deployment gate

v0.7.3 is the first release in this line intended to be exercised on a real Linux host. Keep `enforcement_enabled = false` for the initial run.

Before starting the observation window:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now agentix-nft.service
sudo systemctl enable --now agentix.service
sudo systemctl enable --now agentix-honeypot-port.service
sudo systemctl enable --now agentix-honey.service

sudo agentix status
curl http://127.0.0.1:8080/health
sudo /opt/agentix/.venv/bin/python /opt/agentix/tools/smoke.py --config /opt/agentix/config.toml
```

Record at least once per hour: daemon state/PID age, RSS, CPU, listener health, queue drops, credential rejects, storage/WAL pressure, checkpoint progress, candidate bans, firewall queue/shed/applied counts, restart count, and relevant reverse-proxy/application correlation.

The first 24 hours are an observation gate. The seven-day run is the evidence gate. Do not enable automatic enforcement merely because the process remained alive; review candidate-ban precision and confirm the network layer where blocking will actually occur.

Rollback for a problematic run is simply to stop the Agentix services and leave the host firewall configuration in its previous state. Keep the Agentix database/reports for diagnosis unless they contain data subject to a shorter retention policy.
