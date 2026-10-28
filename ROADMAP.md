# Agentix Lite Roadmap v0.6.3

## v0.6.3 real-world observation gate

Completed:

- three physically isolated ingress lanes
- fair bounded admission
- one-shot non-blocking telemetry client
- no retry/sleep/async backlog in the protected request path
- bounded firewall request queue
- bounded firewall completion mailbox
- batched nft execution
- informational pressure state only
- bounded actor and ghost state
- background PASSIVE SQLite checkpointing
- WAL hard guard and storage shedding
- external HMAC key for new installs
- shadow-mode default
- systemd resource limits
- adversarial transport/storage/firewall tests

## Next step: real-host evidence

The next meaningful work is deployment evidence, not another architecture rewrite:

1. clean Debian/Ubuntu install
2. validate nftables runtime and CAP_NET_ADMIN behavior
3. validate Docker socket permissions and proxy configuration
4. run shadow mode for at least one week
5. collect false-positive examples from a real application
6. measure WAL growth on the real filesystem
7. test restart/recovery and firewall restoration
8. test low-and-slow distributed traffic

## Deliberately postponed

- automatic subnet bans
- mandatory AI/LLM
- distributed queues
- external SIEM pipeline
- full packet capture
- cloud reputation dependency
- web dashboard

Any future analysis layer should consume compact local facts rather than raw secrets, source code or payloads. It must not directly control the firewall.

## What v0.6.3 deliberately does not claim

- `/64` aggregation is not proof that all addresses in a prefix are one actor
- ghost state is not an authorization source; restored reputation is capped
- PASSIVE checkpointing is not guaranteed to reach TRUNCATE while a reader holds a snapshot
- low-signal one-shot events across unrelated prefixes are not globally attributable
- synthetic tests are not a substitute for the planned seven-day VPS Shadow Mode run

## v0.6.5 release boundary

v0.6.5 hardens the boundary immediately before real-host Shadow Mode. It does not add global botnet attribution or a larger memory budget. The key change is bounding WAL-pressure detection in the write path without moving checkpointing into that path.

The next meaningful validation remains real Debian/Ubuntu VPS Shadow Mode, with 24h/48h/7d measurements.

## v0.6.4 release boundary

The local bounded-state design is now considered feature-complete for the first real-host Shadow Mode experiment. Further detection expansion should be driven by observed VPS traffic, not synthetic assumptions.


## v0.7.1 release boundary

The v7 research proposal was reduced to testable primitives rather than a wholesale rewrite. Kernel XDP/eBPF enforcement and io_uring remain future research requiring a real Linux kernel test host, a verifier-safe BPF program, interface-specific measurements and a rollback path.


## v0.7.3 boundary

v0.7.3 is a real-host hardening release. Further kernel-level work such as XDP/eBPF enforcement remains a separate research track and should only enter the main product after a real Linux implementation, verifier review, and end-to-end NIC benchmarks exist.

## v0.8.0 migration boundary

1. Agent-facing MCP gateway in Go.
2. Keep Python detection/storage/firewall core authoritative.
3. Real VPS measurement of MCP request latency, daemon CPU/RSS, queue pressure, and end-to-end event-to-decision latency.
4. Only after measurement, select a hot path for Rust migration.
5. Treat eBPF/LSM, Landlock, and seccomp as optional kernel capability layers with explicit runtime detection and tests.
6. No automatic enforcement expansion merely because a lower-level implementation is available.

## v0.8.0 Python MCP / native validator boundary

The 0.8.0 milestone turns Agentix into an agent-observation interface without replacing the proven Python security core.

Completed:

- read-only MCP STDIO interface;
- modern MCP 2026-07-28 discovery/tool flow;
- legacy MCP initialize compatibility;
- bounded native Go event validator;
- x86-64 and ARM64 native builds;
- explicit separation of native benchmark from security decision path.

### Next measured work

1. Real Debian/Ubuntu VPS Shadow Mode.
2. Measure end-to-end event-to-decision latency, queue shedding, CPU, RSS, WAL, restarts and firewall completion behavior.
3. Exercise MCP from real agent clients using the local STDIO transport.
4. Only if profiling identifies a real hot path, decide whether Rust or another native implementation belongs in that path.
5. Only after a real-host kernel test should eBPF LSM/Landlock/seccomp integration enter the product path.

The project must not turn component benchmarks into system-level guarantees.
