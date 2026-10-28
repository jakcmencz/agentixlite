# Changelog

## 0.8.0 - 2026-10-03

### Agent Network / MCP
- Added a local read-only MCP STDIO server.
- Supports MCP 2026-07-28 `server/discover`, `tools/list` and `tools/call`.
- Retains a 2025-11-25 `initialize` response for legacy clients.
- Exposes only `agentix_status`, `agentix_actor` and `agentix_patterns`.
- MCP cannot enable enforcement, execute shell commands, modify files, call nftables, or mutate Agentix configuration.

### Native component
- Added a small Go native event validator for bounded JSON event validation and component benchmarking.
- Added reproducible x86-64 and ARM64 native builds.
- Native validator remains outside the authoritative decision/storage/firewall path.

### Architecture boundary
- Kept Python as the authoritative control, reputation, storage and enforcement plane.
- Did not add unverified XDP/eBPF, Rust latency guarantees, io_uring, zero-copy claims, or kernel-level autonomous blocking.
- Added explicit documentation separating component benchmarks from end-to-end Agentix capacity.

### Verification
- 102/102 pytest tests pass.
- `compileall` passes.
- shell syntax checks pass.
- Compose YAML parses successfully.
- Go native validator builds for linux/amd64 and linux/arm64.
- 100,000-event component benchmark: Go 0.27 s / 7.9 MB RSS; Python equivalent 1.09 s / 92.2 MB RSS on the build host.
