# Roadmap

## v0.8.0 boundary

The 0.8.0 milestone turns Agentix into an agent-observation interface without replacing the proven Python security core.

Completed:

- read-only MCP STDIO interface;
- modern MCP 2026-07-28 discovery/tool flow;
- legacy MCP initialize compatibility;
- bounded native Go event validator;
- x86-64 and ARM64 native builds;
- explicit separation of native benchmark from security decision path.

## Next measured work

1. Real Debian/Ubuntu VPS Shadow Mode.
2. Measure end-to-end event-to-decision latency, queue shedding, CPU, RSS, WAL, restarts and firewall completion behavior.
3. Exercise MCP from real agent clients using the local STDIO transport.
4. Only if profiling identifies a real hot path, decide whether Rust or another native implementation belongs in that path.
5. Only after a real-host kernel test should eBPF LSM/Landlock/seccomp integration enter the product path.

The project must not turn component benchmarks into system-level guarantees.
