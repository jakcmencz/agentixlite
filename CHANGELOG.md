# Agentix Lite Sentinel changelog

## Unreleased

## v0.8.4 - Beginner-friendly npm package guide and troubleshooting

### Changed
- Rewrote `npm/README.md` (rendered on npmjs.com) into a structured guide covering plain-English basics, Linux VPS Shadow Mode installation, least-privilege status access, MCP client setup (Cursor, Claude Desktop, VS Code, Windsurf, Claude Code, loopback HTTP), tool table, and troubleshooting.
- Rebuilt reproducible Linux AMD64 and ARM64 Go MCP gateway binaries for `0.8.4` and updated the npm launcher SHA256 pin.

## v0.8.3 - Official MCP Registry metadata and release workflow

### Added
- `server.json` for the official MCP Registry (`io.github.jakcmencz/agentixlite`) and `mcpName` in `npm/package.json`, with a unit test keeping versions and identifiers in sync.
- `.github/workflows/release.yml` for the GitHub mirror (`github.com/jakcmencz/agentixlite`): waits for the `agentixlite` npm version, creates a GitHub Release, and publishes `server.json` to the official MCP Registry via GitHub OIDC (`mcp-publisher` SHA256-pinned).

### Changed
- Rebuilt reproducible Linux AMD64 and ARM64 Go MCP gateway binaries for `0.8.3` and updated the npm launcher SHA256 pin.

## v0.8.2 - Deployment hardening and architecture-aware MCP gateway

### Changed
- MCP status reports `enforcement_enabled`; legacy runtime status without this field is reported as unknown rather than guessed.
- Installer and systemd nftables preflight share a fail-closed reconciliation helper. It validates the Agentix sets and chain metadata, rejects unidentified rules, and replaces only the validated Agentix chains while preserving blacklist set contents.
- Shadow Observer reporting includes clearer systemd inspection failures, restart and resource information, firewall shedding breakdowns, and mixed-version detection.
- npm package metadata is aligned to 0.8.2 and its launcher integrity pin is updated for the rebuilt AMD64 gateway. The npm package remains Linux x64 only.

### Added
- Reproducible Go MCP gateway binaries for Linux AMD64 and ARM64, with architecture-aware installer selection and an architecture-neutral systemd executable path.
- Explicit observer timer enable/disable helper.

## v0.8.1 - Single tree, reproducible binaries, Shadow Mode observation

No change to detection, reputation, SQLite storage or firewall logic. Automatic enforcement remains disabled by default.

### Changed
- The two release trees (`go-gateway/`, `python-server/`) are merged into one tree with a single Python core. `go-gateway/` now contains only the Go MCP gateway source; the gateway binary is in `bin/`, the Python MCP server in `mcp/`, the native validator in `native/`.
- `deploy/setup.sh` installs both MCP interfaces and the native validator; `agentix-mcp.service` is still loopback-only and can be skipped with `AGENTIX_MCP_ENABLED=false`.
- `native/agentix-native-fastpath` (x86-64) rebuilt from unchanged source with Go 1.23.2 so it is byte-for-byte reproducible.
- MCP server versions (`mcp/server.py`, `go-gateway/main.go`) report 0.8.1; `bin/agentix-mcp-linux-amd64` rebuilt accordingly.
- GitLab CI: pytest, Go vet/test/race, and a byte-for-byte rebuild check of all committed binaries.

### Added
- `tools/shadow_observe.py` (`sample` / `summarize`): read-only Shadow Mode observation for a real host. Samples runtime status, ingress drops, firewall/checkpoint counters, DB/WAL size, systemd state/restarts/memory/CPU per unit, host memory and loopback MCP health; the summary reports 24 h / 7 d coverage, restart-safe counter deltas, gauge ranges and anomalies.
- `agentix-observe.service` + `agentix-observe.timer` (every 15 min, unprivileged `agentix` user, writes only `/var/lib/agentix/observe`). Enabled by `deploy/setup.sh` unless `AGENTIX_OBSERVE_ENABLED=false`.
- `VPS_SHADOW_MODE.md` rewritten for v0.8.0 with a step-by-step quick path; the v0.7.3 runbook is kept as history.

## v0.8.0 - Agent Network / MCP Gateway

v0.8.0 is a hybrid modernization release. The tested Python security core remains authoritative for detection, reputation, SQLite state, and firewall control. A new Go agent-facing gateway provides a small, read-only MCP surface without moving sensitive payloads out of Agentix.

### Added
- Go 1.23 MCP gateway in `go-gateway/` with no third-party runtime dependencies.
- MCP protocol revision `2026-07-28` support for `server/discover`, `tools/list`, and `tools/call`.
- STDIO transport for local agent clients.
- Stateless Streamable HTTP endpoint on loopback by default.
- Read-only tools: `agentix_status`, `agentix_health`, `agentix_shadow_summary`.
- HTTP request size limit and MCP protocol/method header validation.
- Static Linux amd64 gateway binary in `bin/` for the reference deployment.
- Dedicated `agentix-mcp.service`, loopback-only and without firewall privileges.

### Added (Python MCP server)
- Added a local read-only MCP STDIO server.
- Supports MCP 2026-07-28 `server/discover`, `tools/list` and `tools/call`.
- Retains a 2025-11-25 `initialize` response for legacy clients.
- Exposes only `agentix_status`, `agentix_actor` and `agentix_patterns`.
- MCP cannot enable enforcement, execute shell commands, modify files, call nftables, or mutate Agentix configuration.

### Added (native validator)
- Added a small Go native event validator for bounded JSON event validation and component benchmarking.
- Added reproducible x86-64 and ARM64 native builds.
- Native validator remains outside the authoritative decision/storage/firewall path.

### Security boundary
- MCP never exposes raw HTTP request bodies, source code, secrets, raw event payloads, or per-IP actor records.
- MCP tools cannot change reputation, firewall state, configuration, or files.
- Remote exposure is intentionally not enabled by the service unit. Put an authenticated reverse proxy in front before exposing MCP outside localhost.

### Deliberately not included
- No Rust rewrite of the proven Python security core.
- No claim that Rust provides deterministic nanosecond/p99 latency.
- No production eBPF LSM/XDP enforcement.
- No Landlock/Seccomp policy applied automatically to arbitrary AI agents.
- No automatic firewall enforcement enabled by default.

The migration boundary is intentional: measure the real agent-facing bottleneck first, then replace a measured hot path rather than duplicating security logic in two languages.

## v0.7.3 - deployment hardening

- hardens UNIX socket lifecycle: only owned sockets are removed; active or unrelated paths are preserved; partial-start cleanup is safe and idempotent;
- transport admission uses receiver-local monotonic time instead of attacker-controlled event timestamps;
- distinguishes per-IP rate shedding from per-IP backlog shedding and global queue shedding; only rate violations create bounded flood markers;
- makes firewall completion delivery non-dropping by sizing the completion mailbox for all queued plus in-flight work and applying backpressure only to the firewall worker;
- reports exact successful firewall IPs and refreshes an already-present nftables element so the persisted ban TTL cannot exceed the actual firewall timeout;
- installer now copies `tools/`, installs a working CLI wrapper and runs the TCP honeypot from the shared config;
- nftables preflight moved into a standalone shell script so the systemd unit has no fragile multi-line shell quoting;
- clean shutdown stops new firewall work, commits pending firewall completions, then performs the final daily-stat flush;
- smoke test performs actual HTTP/TCP endpoint checks and explicitly does not claim telemetry delivery;
- production systemd core requires the nftables unit, and the Honey service requires the core service;
- prune maintenance is bounded to 500 actors per pass to avoid a single oversized maintenance transaction;
- Shadow Mode remains the default and automatic enforcement is still disabled.

## 0.7.2 - 2026-09-29

Real-host hardening release.

- Harden transport overload markers as trusted internal-only events.
- Authenticate UNIX datagram senders with Linux peer credentials and keep lane/source checks separate.
- Fix successful SSH login classification so it cannot inherit `ssh_bruteforce` scoring.
- Handle high-load telemetry as operational state rather than attacker reputation.
- Make all SQLite write paths share the same storage/WAL guard.
- Publish daemon-owned runtime status and consume it from CLI/report.
- Add systemd `Type=notify` readiness and `WatchdogSec` heartbeat support without external Python dependencies.
- Count queued and in-flight firewall requests toward `max_active_bans`.
- Prevent receiver startup cleanup from deleting unrelated filesystem paths.
- Keep full daemon startup inside one cleanup boundary so bind failures cannot leak engine/storage resources.
- Make malformed SSH log IPs non-fatal.
- Mount only the Honey socket directory into Docker; host-critical sockets remain outside the container namespace.
- Document CDN/proxy enforcement limits and the non-enforcing meaning of `RATE_LIMIT`.

## 0.7.1 - 2026-09-28

- Added optional exponential reputation decay (`decay_mode = "half_life"`).
- Added fixed-memory Count-Min Sketch primitive for approximate frequency estimation.
- Added experimental bounded mmap SPSC ring buffer. It is explicitly not a lock-free MPSC/MPMC queue and is not wired into production ingest.
- Added adversarial and mathematical regression tests for the new primitives.
- Kept v0.6.5 bounded storage, nftables enforcement, WAL guard and Shadow Mode architecture unchanged.
- Explicitly rejected unverified XDP/eBPF/io_uring performance claims from the v7 proposal.

# Changelog

## v0.6.5

### Shadow Mode hardening
- Added SQLite-native WAL hot-path guard using `PRAGMA wal_checkpoint(NOOP)`.
- Default guard cadence is 32 committed writes.
- Physical filesystem size checks remain as a second layer.
- Exposed WAL guard counters and last observed frame/byte estimate in status/report telemetry.
- Added regression coverage proving attacker-controlled unknown pattern hints do not create unbounded pattern keys.
- Added sustained-reader WAL stress coverage proving shedding occurs without waiting for the filesystem-stat interval.
- 63/63 tests pass.


## v0.6.4

Shadow-Mode observability release dated 2026-09-28.

- explicitly counts low-signal ghost admissions that are discarded without retaining actor identity
- explicitly counts ghost admissions rejected by the per-minute bound
- persists those aggregate counters in `daily_stats` with backward-compatible schema migration
- exposes ghost admission counters in the JSON report without exporting source IPs or raw payloads
- records the release date in runtime/report metadata
- keeps the deliberate low-signal forgetting policy; no distributed backend is introduced

## v0.6.3

Hot-path and benchmark-harness maintenance release for the first real-host Shadow Mode phase.

- optimized fixed /24 IPv4 and /64 IPv6 subnet-key derivation without constructing a full `ip_network` object for every event
- allowed the engine to pass its already-fetched actor row into `Storage.record_patterns`, removing one redundant actor lookup from the common hot path
- made `tools/benchmark.py` run without `tracemalloc` by default so throughput runs are not dominated by allocation tracing overhead
- added `--trace-memory` for explicit heap diagnostics on smaller benchmark runs
- added regression coverage for subnet-key semantics and prefetched-row reuse
- updated the release report with fresh 100k throughput results and explicit benchmark limitations

No detection threshold, firewall safety rule, IPv6 ghost identity rule, storage hard guard, or enforcement default was relaxed.

## v0.6.2

Boundary-hardening release for the first real-host Shadow Mode run.

- capped restored ghost score to prevent weak activity inheriting a strong score from another IPv6 address in the same ghost prefix
- added a sustained-reader SQLite regression test
- tightened checkpoint recovery retry behavior under storage pressure
- expanded adversarial coverage and release integrity checks

## v0.6.1

Deployment-hardening maintenance release for the first real-host Shadow Mode run.
