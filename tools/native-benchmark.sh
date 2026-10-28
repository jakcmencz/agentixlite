#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BINARY="$ROOT/native/agentix-native-fastpath"
INPUT="${1:-$ROOT/native/bench_events.jsonl}"
if [[ ! -x "$BINARY" ]]; then
  echo "native fastpath binary missing: $BINARY" >&2
  exit 1
fi
if [[ ! -f "$INPUT" ]]; then
  echo "input file missing: $INPUT" >&2
  exit 1
fi
exec "$BINARY" < "$INPUT" >/dev/null
