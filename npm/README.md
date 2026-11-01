# agentixlite

npm launcher for the read-only Go MCP gateway of [Agentix Lite Sentinel](https://gitlab.com/jakubrojicek11/agentixlite), a deterministic defensive Linux host guard. Automatic enforcement is disabled by default (Shadow Mode).

The package contains only the static `linux/x64` gateway binary (`agentix-mcp-linux-amd64`, built reproducibly from `go-gateway/`). Before every start the launcher checks the binary's SHA256 and refuses to run it if it doesn't match. The Agentix security core itself (Python) is installed separately on the host, see [`VPS_SHADOW_MODE.md`](https://gitlab.com/jakubrojicek11/agentixlite/-/blob/main/VPS_SHADOW_MODE.md).

## Use

```bash
npx agentixlite            # MCP over STDIO
```

MCP client configuration:

```json
{ "mcpServers": { "agentix": { "command": "npx", "args": ["-y", "agentixlite"] } } }
```

Environment:

| Variable | Default |
|---|---|
| `AGENTIX_STATUS_PATH` | `/run/agentix/status.json` |
| `AGENTIX_MCP_TRANSPORT` | `stdio` (`http` for loopback Streamable HTTP) |
| `AGENTIX_MCP_ADDR` | `127.0.0.1:8765` |

Tools (read-only): `agentix_status`, `agentix_health`, `agentix_shadow_summary`. The gateway cannot change firewall state, run commands or write files. Keep HTTP on loopback unless an authenticated reverse proxy is in front.

Apache License 2.0.
