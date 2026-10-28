# Agentix MCP interface

Agentix Lite Sentinel v0.8.0 exposes a **read-only** Model Context Protocol server for local AI agents.

## Start

```bash
agentix-mcp --config /opt/agentix/config.toml
```

The transport is STDIO. The MCP process must not write human-readable logs to stdout because stdout is the protocol channel.

## Tools

### `agentix_status`

Returns daemon state, enforcement state, database/WAL size, actor/ghost counts, active bans and runtime safety counters.

### `agentix_actor`

Input:

```json
{"ip":"203.0.113.10"}
```

Returns the exact actor state or bounded ghost state for that IP.

### `agentix_patterns`

Input:

```json
{"limit":20}
```

Returns the top deterministic patterns.

## Security boundary

These tools are intentionally read-only. The MCP layer does not call the `ban` or `unban` CLI operations and does not expose arbitrary filesystem, shell, SQL, Docker or nftables access.

The purpose is to let an AI agent observe Agentix without granting the model an execution capability over the host.

For remote MCP deployment, do not expose the STDIO process through an ad-hoc HTTP wrapper. A future remote transport should use the current MCP Streamable HTTP transport and its authorization model rather than the deprecated HTTP+SSE transport. citeturn2search0turn1search4
