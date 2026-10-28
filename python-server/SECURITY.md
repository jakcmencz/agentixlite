# Agentix Lite Sentinel v0.8.0 Security Boundary

## Agent interface

Agentix v0.8.0 exposes a local MCP STDIO interface for AI agents. The interface is read-only. It can inspect runtime status, an actor by IP, and aggregate deterministic patterns.

It cannot:

- enable enforcement;
- ban or unban an address;
- modify configuration;
- execute shell commands;
- access arbitrary files;
- access Docker;
- execute SQL supplied by the model;
- invoke nftables directly.

This is intentional. The first agent-facing interface is an observation plane, not an execution plane.

## Native code boundary

The Go native validator accepts bounded JSON event records and emits validated records. It does not make reputation decisions or perform firewall operations. A native component benchmark must not be interpreted as end-to-end security-agent capacity.

## Kernel features

v0.8.0 does not claim production eBPF LSM, XDP, Landlock or seccomp enforcement. Linux provides these mechanisms, but a safe product integration requires a concrete kernel ABI policy, verifier/load tests, capability model, rollback path, kernel matrix and end-to-end measurements.

Landlock adds process-scoped restrictions, eBPF LSM can implement runtime MAC/audit policies, and seccomp restricts the syscall surface. None of these facts by themselves establish a fixed latency or complete host isolation.

## Existing boundaries retained

- enforcement remains disabled by default;
- temporary bans only;
- no automatic subnet bans;
- allowlist and reserved-address checks remain authoritative;
- bounded queues and bounded state remain mandatory;
- telemetry can be dropped under saturation rather than block the protected application;
- raw request bodies and raw headers are not persisted by the Honey path;
- sensitive source code, secrets and payloads must remain inside Sentinel and must not be sent to external observability/OTel.

## Remote MCP

Do not expose the local STDIO MCP server through an ad-hoc HTTP bridge. A future remote Agentix interface should use the current MCP Streamable HTTP transport with explicit authorization and origin/host protections. Legacy HTTP+SSE is not the target for new deployments.
