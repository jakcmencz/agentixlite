#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALL_DIR="/opt/agentix"
STATE_DIR="/var/lib/agentix"
USER="agentix"
GROUP="agentix"
PYTHON_BIN="${PYTHON_BIN:-python3}"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Run as root: sudo bash deploy/setup.sh" >&2
  exit 1
fi

for cmd in nft docker systemctl systemd-tmpfiles; do
  command -v "$cmd" >/dev/null || { echo "$cmd required" >&2; exit 1; }
done
command -v "$PYTHON_BIN" >/dev/null || { echo "$PYTHON_BIN required" >&2; exit 1; }

PYTHON_VERSION="$($PYTHON_BIN -c 'import sys; print(f"{sys.version_info[0]}.{sys.version_info[1]}")')"
if ! "$PYTHON_BIN" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 12) else 1)'; then
  echo "Python 3.12+ required; found $PYTHON_VERSION. Set PYTHON_BIN=python3.12 if available." >&2
  exit 1
fi

docker compose version >/dev/null || { echo "Docker Compose plugin required" >&2; exit 1; }
"$PYTHON_BIN" -m venv --help >/dev/null 2>&1 || { echo "python3-venv required for $PYTHON_BIN" >&2; exit 1; }

if ! getent group "$GROUP" >/dev/null; then groupadd --system "$GROUP"; fi
if ! id "$USER" >/dev/null 2>&1; then useradd --system --gid "$GROUP" --home /nonexistent --shell /usr/sbin/nologin "$USER"; fi
if getent group systemd-journal >/dev/null; then usermod -a -G systemd-journal "$USER"; fi

install -d -m 0755 "$INSTALL_DIR"
install -d -m 0750 "$STATE_DIR" "$STATE_DIR/reports" "$STATE_DIR/observe"

cp -a \
  "$ROOT/agentix" \
  "$ROOT/config.toml" \
  "$ROOT/honey_api" \
  "$ROOT/docker-compose.yml" \
  "$ROOT/tools" \
  "$ROOT/mcp" \
  "$ROOT/native" \
  "$ROOT/bin" \
  "$INSTALL_DIR/"
chown -R "$USER":"$GROUP" "$STATE_DIR"

"$PYTHON_BIN" -m venv "$INSTALL_DIR/.venv"

install -D -m 0644 "$ROOT/deploy/agentix.nft" /etc/agentix/agentix.nft
install -D -m 0644 "$ROOT/systemd/agentix-tmpfiles.conf" /etc/tmpfiles.d/agentix.conf
for unit in agentix.service agentix-nft.service agentix-honey.service agentix-honeypot-port.service agentix-report.service agentix-report.timer agentix-mcp.service agentix-observe.service agentix-observe.timer; do
  install -D -m 0644 "$ROOT/systemd/$unit" "/etc/systemd/system/$unit"
done

AGENTIX_GID="$(getent group "$GROUP" | cut -d: -f3)"
printf 'AGENTIX_GID=%s\n' "$AGENTIX_GID" > "$INSTALL_DIR/.env"
chown root:"$GROUP" "$INSTALL_DIR/.env"
chmod 0640 "$INSTALL_DIR/.env"

systemd-tmpfiles --create /etc/tmpfiles.d/agentix.conf

bash "$ROOT/tools/nft-reconcile.sh" /etc/agentix/agentix.nft

systemctl daemon-reload
systemctl enable --now agentix-nft.service
systemctl enable --now agentix.service
systemctl enable --now agentix-honeypot-port.service

# The Go MCP gateway is loopback-only and read-only. A reverse proxy/auth layer is
# required before exposing it beyond the host.
case "${AGENTIX_MCP_ENABLED:-true}" in
  true)
    bash "$ROOT/deploy/select-mcp-binary.sh" "$INSTALL_DIR/bin"
    systemctl enable --now agentix-mcp.service
    ;;
  false)
    systemctl disable --now agentix-mcp.service
    ;;
  *)
    echo "AGENTIX_MCP_ENABLED must be 'true' or 'false'" >&2
    exit 2
    ;;
esac

cd "$INSTALL_DIR"
docker compose build honey-api
systemctl enable --now agentix-honey.service
systemctl enable --now agentix-report.timer

# Read-only Shadow Mode observation samples (see VPS_SHADOW_MODE.md).
bash "$ROOT/deploy/observer-timer.sh"

cat > /usr/local/bin/agentix <<'EOF'
#!/bin/sh
set -eu
cd /opt/agentix
exec /opt/agentix/.venv/bin/python -m agentix.cli "$@"
EOF
chmod 0755 /usr/local/bin/agentix

chown -R root:root "$INSTALL_DIR"
chown -R "$USER":"$GROUP" "$STATE_DIR"

printf '\nAgentix Lite Sentinel 0.8.4 installed in SHADOW mode.\n'
printf 'Check: sudo agentix status\n'
printf 'Health: curl http://127.0.0.1:8080/health\n'
printf 'MCP (Go gateway, HTTP): curl http://127.0.0.1:8765/health\n'
printf 'MCP (Go gateway, STDIO): AGENTIX_MCP_TRANSPORT=stdio /opt/agentix/bin/agentix-mcp\n'
printf 'MCP (Python, STDIO): sudo agentix --config /opt/agentix/config.toml mcp\n'
printf 'Observe: sudo -u agentix /opt/agentix/.venv/bin/python /opt/agentix/tools/shadow_observe.py summarize\n'
printf 'Smoke: /opt/agentix/.venv/bin/python /opt/agentix/tools/smoke.py --config /opt/agentix/config.toml\n'
