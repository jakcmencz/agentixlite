#!/usr/bin/env bash
set -euo pipefail

bin_dir="${1:?Usage: select-mcp-binary.sh BIN_DIR [ARCH]}"
arch="${2:-$(uname -m)}"

case "$arch" in
  x86_64|amd64)
    binary="agentix-mcp-linux-amd64"
    ;;
  aarch64|arm64)
    binary="agentix-mcp-linux-arm64"
    ;;
  *)
    echo "Unsupported Linux architecture: $arch" >&2
    exit 2
    ;;
esac

source_path="$bin_dir/$binary"

if [[ ! -f "$source_path" || ! -x "$source_path" ]]; then
  echo "required MCP binary is missing or not executable: $source_path" >&2
  exit 1
fi

destination="$bin_dir/agentix-mcp"
temporary="$bin_dir/.agentix-mcp.$$"

trap 'rm -f "$temporary"' EXIT

cp "$source_path" "$temporary"
chmod 0755 "$temporary"
mv -f "$temporary" "$destination"

printf '%s\n' "$binary"
