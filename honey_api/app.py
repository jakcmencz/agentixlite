from __future__ import annotations

import hashlib
import ipaddress
import os
import re
from urllib.parse import unquote
from typing import Any

from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse

from agentix.client import NonBlockingUnixDatagramClient
from agentix.events import classify_honey_lane, make_honey_event_from_metadata

NORMAL_SOCKET_PATH = os.environ.get("AGENTIX_NORMAL_SOCKET", "/run/agentix/events.sock")
HONEY_CRITICAL_SOCKET_PATH = os.environ.get("AGENTIX_HONEY_CRITICAL_SOCKET", "/run/agentix/honey-critical.sock")
HOST_CRITICAL_SOCKET_PATH = os.environ.get("AGENTIX_HOST_CRITICAL_SOCKET", "/run/agentix/host-critical.sock")
MAX_BODY_BYTES = 1_000_000
MAX_HINT_INPUT = 2048

SQLI_RE = re.compile(r"(?:union\s+select|sleep\s*\(|benchmark\s*\(|\bor\s+1\s*=\s*1\b)", re.I)
TRAVERSAL_RE = re.compile(r"(?:\.\./|%2e%2e%2f|%252e)", re.I)


def _trusted_proxy_networks() -> tuple[object, ...]:
    out = []
    for item in os.environ.get("AGENTIX_TRUSTED_PROXY_CIDRS", "").split(","):
        item = item.strip()
        if not item:
            continue
        try:
            out.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            continue
    return tuple(out)


TRUSTED_PROXY_NETWORKS = _trusted_proxy_networks()
TELEMETRY: NonBlockingUnixDatagramClient | None = None
TELEMETRY_PATHS: tuple[str, str, str] | None = None
app = FastAPI(title="Agentix Honey API", docs_url=None, redoc_url=None)


def _client_ip(request: Request) -> str:
    peer = request.client.host if request.client else "0.0.0.0"
    try:
        peer_ip = ipaddress.ip_address(peer)
    except ValueError:
        return "0.0.0.0"

    # Never trust X-Forwarded-For from an untrusted immediate peer.
    if not any(peer_ip in net for net in TRUSTED_PROXY_NETWORKS):
        return str(peer_ip)

    # Walk X-Forwarded-For from right to left. This prevents a client from
    # spoofing the first list item when a trusted proxy appends the real peer.
    # Trusted proxy hops are skipped; the nearest untrusted address is used.
    for raw in reversed(request.headers.get("x-forwarded-for", "").split(",")):
        candidate = raw.strip()
        if not candidate:
            continue
        try:
            candidate_ip = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if any(candidate_ip in net for net in TRUSTED_PROXY_NETWORKS):
            continue
        return str(candidate_ip)

    return str(peer_ip)


def _hint(target: str) -> str:
    value = unquote(target[:MAX_HINT_INPUT]).lower()
    if SQLI_RE.search(value):
        return "sqli_probe"
    if TRAVERSAL_RE.search(value):
        return "path_traversal_probe"
    if "/api/v2/admin/config" in value or "/debug/env" in value:
        return "admin_config_probe"
    if "/api/v2/user/update/1" in value:
        return "admin_targeting"
    return ""


def _telemetry() -> NonBlockingUnixDatagramClient:
    global TELEMETRY, TELEMETRY_PATHS
    paths = (NORMAL_SOCKET_PATH, HONEY_CRITICAL_SOCKET_PATH, HOST_CRITICAL_SOCKET_PATH)
    if TELEMETRY is None or TELEMETRY_PATHS != paths:
        if TELEMETRY is not None:
            TELEMETRY.close()
        TELEMETRY = NonBlockingUnixDatagramClient({
            "normal": paths[0],
            "honey_critical": paths[1],
            "host_critical": paths[2],
        })
        TELEMETRY_PATHS = paths
    return TELEMETRY


def emit(request: Request, status: int, *, bytes_in: int = 0, body_sha256: str = "", target: str | None = None) -> None:
    target = (request.url.path + ("?" + request.url.query if request.url.query else "")) if target is None else target
    hint = _hint(target)
    event = make_honey_event_from_metadata(
        ip=_client_ip(request), method=request.method, path=request.url.path, status=status,
        bytes_in=bytes_in, body_sha256=body_sha256, user_agent=request.headers.get("user-agent"),
        hinted_pattern=hint,
    )
    lane = classify_honey_lane(hint, target)
    # One non-blocking send. No retry, no asyncio task, no internal queue.
    _telemetry().send(event, lane)


async def read_bounded_body(request: Request, limit: int = MAX_BODY_BYTES) -> tuple[int, str]:
    total = 0
    digest = hashlib.sha256()
    async for chunk in request.stream():
        total += len(chunk)
        if total > limit:
            raise ValueError("request body too large")
        digest.update(chunk)
    return total, digest.hexdigest()[:16] if total else ""


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/api/v2/admin/config")
async def admin_config(request: Request, x_admin_token: str | None = Header(default=None)):
    emit(request, 403)
    return JSONResponse(
        {"status": "error", "message": "Admin token invalid" if x_admin_token else "Admin token required"},
        status_code=403,
    )


@app.get("/debug/env")
async def debug_env(request: Request):
    emit(request, 200)
    return {"debug": False, "environment": "staging"}


@app.get("/api/v2/payment/status")
async def payment_status(request: Request):
    emit(request, 200)
    return {"payment": "pending", "provider": "sandbox"}


@app.post("/api/v2/user/update/{user_id}")
async def update_user(user_id: int, request: Request):
    cl = request.headers.get("content-length")
    if cl:
        try:
            if int(cl) > MAX_BODY_BYTES:
                emit(request, 413)
                return JSONResponse({"detail": "Request too large"}, status_code=413)
        except ValueError:
            emit(request, 400)
            return JSONResponse({"detail": "Invalid Content-Length"}, status_code=400)
    try:
        size, digest = await read_bounded_body(request)
    except ValueError:
        emit(request, 413)
        return JSONResponse({"detail": "Request too large"}, status_code=413)
    emit(request, 200, bytes_in=size, body_sha256=digest, target=request.url.path)
    return {"status": "success", "msg": f"User {user_id} updated (MOCK)"}


@app.exception_handler(404)
async def not_found(request: Request, exc: Any):
    emit(request, 404)
    return JSONResponse({"detail": "Not Found"}, status_code=404)
