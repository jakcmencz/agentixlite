# agentixlite

Agentix Lite Sentinel **v0.8.0**: a small, deterministic, defensive Linux host guard with bounded telemetry and a read-only interface for AI agents (Model Context Protocol, MCP).

This repository contains two variants of the v0.8.0 release. Both share the same Python security core (detection, reputation, SQLite state, nftables control). In both, that core stays the only authority for security decisions, and automatic enforcement is **disabled by default** (Shadow Mode).

| Folder | Agent interface | Native component | Tests recorded for v0.8.0 |
|---|---|---|---|
| [`go-gateway/`](go-gateway/) | Go MCP gateway (`mcp/`), STDIO + loopback Streamable HTTP | prebuilt static `bin/agentix-mcp-linux-amd64` | pytest 99 passed; `go test`, `-race`, `vet` PASS |
| [`python-server/`](python-server/) | Python MCP STDIO server (`mcp/server.py`, `agentix-mcp`) | Go event validator `native/` (x86-64 + ARM64 builds) | pytest 102 passed |

## go-gateway

A Go 1.23 MCP gateway with no third-party dependencies. It reads only the daemon's runtime status file and exposes three read-only tools: `agentix_status`, `agentix_health` and `agentix_shadow_summary`. The supplied systemd unit binds it to `127.0.0.1:8765` and gives it no firewall privileges.

```bash
cd go-gateway
make mcp-test     # go test ./...
make mcp-build    # rebuilds bin/agentix-mcp-linux-amd64
```

See [`go-gateway/README.md`](go-gateway/README.md), [`go-gateway/SECURITY.md`](go-gateway/SECURITY.md) and [`go-gateway/V0.8.0_TEST_REPORT.txt`](go-gateway/V0.8.0_TEST_REPORT.txt).

## python-server

A local, read-only MCP STDIO server built into the Python package (`agentix-mcp` or `agentix mcp`). It exposes three tools: `agentix_status`, `agentix_actor` and `agentix_patterns`. The optional Go validator in `native/` is used for component benchmarks only. It sits outside the decision and firewall path.

```bash
cd python-server
python3 -m pytest -q
agentix-mcp --config /opt/agentix/config.toml
```

See [`python-server/README.md`](python-server/README.md), [`python-server/docs/AGENT_MCP.md`](python-server/docs/AGENT_MCP.md) and [`python-server/CHANGELOG.md`](python-server/CHANGELOG.md).

## Scope and limits

- No MCP tool can ban or unban, change configuration, write files or run shell commands.
- The test results are from the release build environment. They do not certify a specific kernel, nftables setup, Docker Engine, reverse proxy or real Internet traffic.
- Before you enable enforcement or expose MCP outside localhost, run it in Shadow Mode on a dedicated Debian/Ubuntu VPS and measure it there.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).

Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing permissions and limitations under the License.
