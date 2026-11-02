#!/usr/bin/env bash
set -euo pipefail

case "${AGENTIX_OBSERVE_ENABLED:-true}" in
  true)
    systemctl enable --now agentix-observe.timer
    ;;
  false)
    systemctl disable --now agentix-observe.timer
    ;;
  *)
    echo "AGENTIX_OBSERVE_ENABLED must be 'true' or 'false'" >&2
    exit 2
    ;;
esac
