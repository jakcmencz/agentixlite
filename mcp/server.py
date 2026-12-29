from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

from agentix.cli import _storage
from agentix.config import load_config
from agentix.runtime import read_status, runtime_state

PROTOCOL_MODERN = "2026-07-28"
PROTOCOL_LEGACY = "2025-11-25"
SERVER_NAME = "agentix-lite-sentinel"
SERVER_VERSION = "0.8.3"


def _response(req_id: Any, result: dict[str, Any], *, modern: bool) -> dict[str, Any]:
    if modern:
        result = dict(result)
        result.setdefault("resultType", "complete")
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": result,
            "_meta": {
                "io.modelcontextprotocol/serverInfo": {
                    "name": SERVER_NAME,
                    "version": SERVER_VERSION,
                }
            },
        }
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _error(req_id: Any, code: int, message: str, *, modern: bool) -> dict[str, Any]:
    result = {"code": code, "message": message}
    out = {"jsonrpc": "2.0", "id": req_id, "error": result}
    if modern:
        out["_meta"] = {
            "io.modelcontextprotocol/serverInfo": {
                "name": SERVER_NAME,
                "version": SERVER_VERSION,
            }
        }
    return out


def _modern(params: dict[str, Any]) -> bool:
    meta = params.get("_meta")
    return isinstance(meta, dict) and meta.get("io.modelcontextprotocol/protocolVersion") == PROTOCOL_MODERN


def _tool_list() -> list[dict[str, Any]]:
    return [
        {
            "name": "agentix_status",
            "description": "Read the current Agentix daemon runtime status and bounded safety counters. Read-only.",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
            "outputSchema": {"type": "object"},
        },
        {
            "name": "agentix_actor",
            "description": "Read one actor's current reputation state by IP address. Read-only.",
            "inputSchema": {
                "type": "object",
                "properties": {"ip": {"type": "string", "description": "IPv4 or IPv6 address"}},
                "required": ["ip"],
                "additionalProperties": False,
            },
            "outputSchema": {"type": "object"},
        },
        {
            "name": "agentix_patterns",
            "description": "Read the top deterministic security patterns observed by Agentix. Read-only.",
            "inputSchema": {
                "type": "object",
                "properties": {"limit": {"type": "integer", "minimum": 1, "maximum": 50, "default": 20}},
                "additionalProperties": False,
            },
            "outputSchema": {"type": "object"},
        },
    ]


def _text_result(data: Any) -> dict[str, Any]:
    encoded = json.dumps(data, sort_keys=True, separators=(",", ":"))
    return {"content": [{"type": "text", "text": encoded}], "structuredContent": data}


def _call_tool(cfg, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    if name == "agentix_status":
        runtime = runtime_state(read_status(cfg.runtime_status_path))
        db = _storage(cfg)
        try:
            return _text_result({
                "version": SERVER_VERSION,
                "runtime": runtime,
                "enforcement_enabled": cfg.enforcement_enabled,
                "db_bytes": db.db_size_bytes(),
                "wal_bytes": db.wal_size_bytes(),
                "actors": db._actor_count,
                "ghosts": db._ghost_count,
                "active_bans": db.count_active_bans(time.time()),
                "max_active_bans": cfg.max_active_bans,
            })
        finally:
            db.close()

    if name == "agentix_actor":
        ip = str(arguments.get("ip", ""))
        import ipaddress
        try:
            ip = str(ipaddress.ip_address(ip))
        except ValueError as exc:
            raise ValueError("invalid IP address") from exc
        db = _storage(cfg)
        try:
            row = db.get_actor(ip)
            if row is not None:
                return _text_result({"state": "actor", "actor": dict(row)})
            ghost = db.get_ghost(ip)
            if ghost is not None:
                return _text_result({"state": "ghost", "ghost": dict(ghost)})
            return _text_result({"state": "not_found", "ip": ip})
        finally:
            db.close()

    if name == "agentix_patterns":
        limit = int(arguments.get("limit", 20))
        if not 1 <= limit <= 50:
            raise ValueError("limit must be between 1 and 50")
        db = _storage(cfg)
        try:
            return _text_result({"patterns": [dict(row) for row in db.top_patterns(limit)]})
        finally:
            db.close()

    raise KeyError(name)


def _handle(req: dict[str, Any], cfg) -> dict[str, Any] | None:
    req_id = req.get("id")
    method = req.get("method")
    params = req.get("params")
    if not isinstance(params, dict):
        params = {}
    modern = _modern(params)

    if method == "server/discover":
        return _response(req_id, {
            "supportedVersions": [PROTOCOL_MODERN, PROTOCOL_LEGACY],
            "capabilities": {"tools": {"listChanged": False}},
            "instructions": "Agentix exposes read-only security telemetry. Tool calls never enable enforcement.",
            "ttlMs": 1000,
            "cacheScope": "private",
        }, modern=True)

    if method == "initialize":
        return _response(req_id, {
            "protocolVersion": PROTOCOL_LEGACY,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            "instructions": "Read-only Agentix telemetry server.",
        }, modern=False)

    if method == "notifications/initialized":
        return None

    if method == "ping":
        return _response(req_id, {}, modern=modern)

    if method == "tools/list":
        return _response(req_id, {"tools": _tool_list(), "ttlMs": 1000, "cacheScope": "private"}, modern=modern)

    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments", {})
        if not isinstance(name, str) or not isinstance(args, dict):
            return _error(req_id, -32602, "invalid tools/call parameters", modern=modern)
        try:
            return _response(req_id, _call_tool(cfg, name, args), modern=modern)
        except KeyError:
            return _error(req_id, -32602, f"unknown tool: {name}", modern=modern)
        except Exception as exc:
            return _error(req_id, -32602, str(exc)[:240], modern=modern)

    return _error(req_id, -32601, f"method not found: {method}", modern=modern)


def serve_stdio(config_path: str) -> int:
    cfg = load_config(config_path)
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
            if not isinstance(req, dict) or req.get("jsonrpc") != "2.0":
                raise ValueError("invalid JSON-RPC request")
            response = _handle(req, cfg)
        except Exception as exc:
            response = _error(None, -32600, str(exc)[:240], modern=False)
        if response is not None:
            sys.stdout.write(json.dumps(response, separators=(",", ":"), sort_keys=True) + "\n")
            sys.stdout.flush()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Agentix Lite Sentinel MCP server")
    parser.add_argument("--config", default=os.environ.get("AGENTIX_CONFIG", "/opt/agentix/config.toml"))
    parser.add_argument("--stdio", action="store_true", default=True)
    args = parser.parse_args(argv)
    return serve_stdio(args.config)


if __name__ == "__main__":
    raise SystemExit(main())
