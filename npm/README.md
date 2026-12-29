# agentixlite

**Read-only MCP gateway for [Agentix Lite Sentinel](https://gitlab.com/jakubrojicek11/agentixlite)** — let your AI assistant check the health and security telemetry of a Linux server without giving it shell, file, or firewall access.

---

## 1. The Basics (What is this?)

**Agentix Lite Sentinel** is a lightweight, deterministic security guard for Linux servers (VPS). It watches incoming traffic and system sensors, scores suspicious behavior, and records what it would block. **Automatic blocking is OFF by default (Shadow Mode)** — it only observes until you explicitly enable enforcement.

This npm package (**`agentixlite`**) is **the read-only MCP bridge** to that server:

```text
Linux VPS (Agentix Python daemon)
   └── writes sanitized snapshot ──▶ /run/agentix/status.json
                                           │
                                           ▼ (read-only)
                                   npx agentixlite  (Go MCP gateway, SHA256-verified)
                                           │
                                           ▼ (MCP over STDIO or loopback HTTP)
                           AI Client (Cursor, Claude, VS Code, Windsurf)
```

### What `agentixlite` does — and what it NEVER does

- **Does:** Gives an AI agent three read-only tools (`agentix_status`, `agentix_health`, `agentix_shadow_summary`) to inspect daemon health, event counts, queue pressure, and Shadow Mode candidate bans.
- **Never does:** Cannot run shell commands, read/write arbitrary files, change `nftables` firewall rules, ban or unban IPs, or expose IP addresses, raw request payloads, source code, or secrets.
- **Integrity check:** Before every start, the Node launcher verifies the bundled `linux/x64` Go binary's SHA256 hash and refuses to run if it does not match.

> **Important:** `npx agentixlite` is only the MCP gateway. To get live telemetry, the Agentix security daemon must be installed and running on the Linux host (see Step 2 below).

---

## 2. Quick Start: Set Up the Server (Linux VPS)

If you do not have Agentix installed on your Linux server yet:

### Requirements
- Debian or Ubuntu Linux (`x64` or `arm64`) — recommended: a dedicated small VPS
- Python 3.12+ (with `python3-venv`), `systemd`, `nftables`, Docker Engine + Compose plugin
- At least 512 MiB RAM (1 GiB recommended)

### Install in Shadow Mode (no automatic blocking)

```bash
git clone https://gitlab.com/jakubrojicek11/agentixlite.git
cd agentixlite
sudo bash deploy/setup.sh
```

If your default `python3` is older than 3.12, pass the 3.12 binary explicitly:

```bash
sudo PYTHON_BIN=python3.12 bash deploy/setup.sh
```

### Verify the server is running

```bash
sudo agentix status
curl -fsS http://127.0.0.1:8765/health
```

`agentix status` should report `enforcement: shadow` and `/health` should return `{"ok":true,...}`.

### Status file permissions (for local STDIO MCP)

`/run/agentix/status.json` is owned by `agentix:agentix` (`0640`). For least-privilege access without granting your desktop user group write access to `/run/agentix`, either:
- use the loopback HTTP gateway installed by `deploy/setup.sh` (`agentix-mcp.service` on `127.0.0.1:8765`), or
- set `AGENTIX_STATUS_PATH` to a read-only exported snapshot readable by your MCP client user.

---

## 3. Connect `agentixlite` to Your AI Client (`linux/x64`)

### Quick terminal test

```bash
printf '{"jsonrpc":"2.0","id":1,"method":"server/discover"}\n' | npx -y agentixlite
```

You should see a JSON-RPC response containing `"name":"agentix-lite-sentinel"` and the current version.

### Cursor / Claude Desktop / VS Code / Windsurf (Devin Desktop)

Add this to your MCP configuration file:

```json
{
  "mcpServers": {
    "agentix": {
      "command": "npx",
      "args": ["-y", "agentixlite"]
    }
  }
}
```

### Claude Code

```bash
claude mcp add agentix -- npx -y agentixlite
```

### Optional: Loopback HTTP mode

By default, `agentixlite` uses `stdio`. To run it as a local Streamable HTTP server instead:

```bash
AGENTIX_MCP_TRANSPORT=http AGENTIX_MCP_ADDR=127.0.0.1:8765 npx -y agentixlite
```

- Health check: `GET http://127.0.0.1:8765/health`
- MCP endpoint: `POST http://127.0.0.1:8765/mcp`

Keep HTTP bound to `127.0.0.1` unless you place an authenticated reverse proxy in front of it.

---

## 4. Available Tools (What Your AI Can Ask)

All tools take no arguments and are strictly read-only:

| Tool | What it returns | Example prompt for your AI |
|---|---|---|
| `agentix_health` | Whether the daemon is running (`ok`, `state`, `pid_alive`, `status_fresh` < 30s) | *"Check if Agentix is healthy on this host."* |
| `agentix_shadow_summary` | Operating mode (`shadow` / `enforcement` / `unknown`), `events_processed`, `candidate_bans`, `bans`, shedding & pressure counters | *"Give me a Shadow Mode summary from Agentix."* |
| `agentix_status` | Full sanitized daemon snapshot (version, PID, enforcement flag, listeners, queues, ingress, storage, firewall counters — no IPs or payloads) | *"Inspect Agentix queues and storage pressure."* |

---

## 5. Configuration (Environment Variables)

| Variable | Default | Purpose |
|---|---|---|
| `AGENTIX_STATUS_PATH` | `/run/agentix/status.json` | Path to the runtime status JSON file written by the Agentix daemon |
| `AGENTIX_MCP_TRANSPORT` | `stdio` | Transport mode: `stdio` or `http` (loopback Streamable HTTP) |
| `AGENTIX_MCP_ADDR` | `127.0.0.1:8765` | Listen address when `AGENTIX_MCP_TRANSPORT=http` |

---

## 6. Troubleshooting (When Something Does Not Work)

### Tool returns `"Agentix runtime status unavailable"`
The gateway started fine, but could not read `/run/agentix/status.json`.
1. Check if the daemon is running:
   ```bash
   sudo systemctl status agentix --no-pager
   ```
2. Check file permissions — your user must be able to read `/run/agentix/status.json`:
   ```bash
   ls -la /run/agentix/status.json
   id
   ```
   If your user cannot read `/run/agentix/status.json` (`0640 agentix:agentix`), either query the loopback HTTP gateway (`agentix-mcp.service` on `127.0.0.1:8765`) or set `AGENTIX_STATUS_PATH` to a read-only snapshot path readable by your MCP client user.

### `only linux/x64 is supported (got ...)`
This npm package bundles only the static `linux/x64` gateway binary.
- **Linux ARM64:** Use `bin/agentix-mcp-linux-arm64` from the [main repository](https://gitlab.com/jakubrojicek11/agentixlite) (`deploy/setup.sh` selects the right architecture automatically).
- **macOS / Windows:** Agentix is a Linux host guard. Run it on your Linux VPS and access it over SSH or an authenticated reverse proxy — never expose loopback HTTP directly to the internet.

### `gateway binary SHA256 mismatch; refusing to run`
The launcher detected that the bundled binary does not match its pinned SHA256 digest. Clear the npm cache and reinstall:
```bash
npm cache clean --force
npx -y agentixlite
```

### `agentix_health` returns `ok: false`
Check the fields `pid_alive` and `status_fresh` in the response:
- `pid_alive: false` → the daemon stopped; inspect logs with `sudo journalctl -u agentix -n 50 --no-pager`.
- `status_fresh: false` → the status file has not updated in the last 30 seconds; check host load and `agentix.service` logs.

### `deploy/setup.sh` fails on the server
- **`Python 3.12+ required`** → install Python 3.12 + `python3.12-venv`, then run `sudo PYTHON_BIN=python3.12 bash deploy/setup.sh`.
- **`nft required` / `docker required` / `Docker Compose plugin required`** → install `nftables` and Docker Engine with the Compose plugin before rerunning `setup.sh`.

### HTTP mode returns `400 HeaderMismatch` or `406`
Streamable HTTP requests to `POST /mcp` must include:
- `Content-Type: application/json`
- `Accept: application/json, text/event-stream`

---

## 7. Project Status & Links

- **Canonical repository (GitLab):** [gitlab.com/jakubrojicek11/agentixlite](https://gitlab.com/jakubrojicek11/agentixlite)
- **GitHub mirror & Releases:** [github.com/jakcmencz/agentixlite](https://github.com/jakcmencz/agentixlite)
- **VPS Shadow Mode runbook (24h / 7d validation):** [`VPS_SHADOW_MODE.md`](https://gitlab.com/jakubrojicek11/agentixlite/-/blob/main/VPS_SHADOW_MODE.md)
- **Security model:** [`SECURITY.md`](https://gitlab.com/jakubrojicek11/agentixlite/-/blob/main/SECURITY.md)
- **Changelog:** [`CHANGELOG.md`](https://gitlab.com/jakubrojicek11/agentixlite/-/blob/main/CHANGELOG.md)

*Note: Local automated tests and reproducible builds pass; real-host VPS Shadow Mode validation is guided by `VPS_SHADOW_MODE.md`. Automatic enforcement remains disabled by default.*

Licensed under **Apache License 2.0**.
