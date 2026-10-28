# Security Model

Agentix Lite Sentinel is defensive host software. Its primary failure preference is **lose telemetry before blocking the protected application**.

## Trust boundaries

The host core trusts only events arriving on the expected Unix socket, originating from a source type allowed for that lane, and carrying kernel-authenticated sender credentials. Linux `SO_PASSCRED`/`SCM_CREDENTIALS` are used to distinguish the Honey UID from the host sensor UID. This authenticates the sending process, not the truthfulness of a compromised sensor process.

The Honey container is a low-trust decoy application. It has no Docker socket and only receives the Honey-only socket directory as a read-only bind mount. The host-critical socket lives in a separate directory that is not mounted into the container. Keeping a directory mount rather than binding individual socket files also avoids stale socket inodes after Agentix restarts. Docker documents read-only bind mounts as preventing container writes to the host mount.

`X-Forwarded-For` is ignored unless the immediate peer belongs to an explicitly configured trusted proxy CIDR. Correct proxy configuration remains an operator responsibility.

## Telemetry client contract

The Honey API uses a deliberately minimal non-blocking Unix datagram client:

- one send attempt
- no retry loop
- no sleep
- no disk spool
- no application-level telemetry queue
- `EAGAIN` / `ENOBUFS` / missing receiver means the event is dropped

This keeps telemetry from becoming a hidden availability dependency of the protected application.

## Data handling

Raw HTTP request bodies and raw headers are not persisted.

Query strings may be inspected locally for short-lived classification, but raw query text is not emitted as the event path.

Ghost records contain an HMAC fingerprint rather than the original IP address. IPv6 ghosts are prefix-aggregated by configuration. Restored ghost reputation is capped by `ghost_restore_max_score` so a shared prefix cannot independently transfer a high score to a new address. The HMAC key is stored separately on new installations.

Sensitive application content, source code and secrets are outside the telemetry contract. Do not export raw payloads or source data to external observability systems.

## Storage failure behavior

SQLite uses WAL mode with a bounded total footprint and a separate PASSIVE checkpoint worker. A hard WAL guard causes storage shedding rather than allowing unbounded disk growth.

A PASSIVE checkpoint is intentionally used during normal operation because SQLite documents that it does as much checkpoint work as possible without waiting for readers or writers. A final TRUNCATE checkpoint is attempted only after all frames are checkpointed, and it can remain blocked while a reader holds an older WAL snapshot. Under sustained pressure, Agentix sheds telemetry at the hard WAL guard rather than relying on eventual TRUNCATE success. The guard is a shedding threshold, not a byte-exact filesystem ceiling, because size checks are intentionally amortized across writes.

## Enforcement

Automatic enforcement is disabled by default. Automatic bans are temporary and subject to allowlist, reserved-address and capacity guards.

No automatic subnet ban is implemented.

## Denial-of-service assumptions

No small host agent can honestly claim to absorb arbitrary volumetric DDoS traffic. Agentix therefore bounds:

- kernel ingress sockets
- event queues
- per-IP state
- persistent actors
- ghost state
- SQLite/WAL footprint
- firewall request queue
- firewall completion state
- firewall actuator batch rate

Telemetry may be dropped during saturation.

## Recommended deployment sequence

1. Run in shadow mode.
2. Inspect candidate bans and false positives.
3. Test behind the actual reverse proxy/CDN configuration.
4. Validate nftables behavior on the target kernel.
5. Validate systemd memory/CPU limits.
6. Enable enforcement only for a narrowly understood deployment.

## Bounded forgetting

### Counter and WAL bounds (v0.6.5)
Pattern counters use a closed set of deterministic pattern names. Attacker-controlled `hinted_pattern` strings are accepted only as bounded event metadata and are not inserted into `pattern_counts` unless they match a known detector. In-memory rate/sketch stores are independently capped.

SQLite WAL pressure has two layers: a hot-path SQLite frame-count guard and a slower physical filesystem-size guard. The hot-path guard is intentionally not a checkpoint and does not itself shrink the WAL. Checkpointing and physical truncation remain maintenance responsibilities.


Low-signal actor state may be deliberately discarded when it is not eligible for ghost promotion. v0.6.4 records aggregate admission-drop counters for operational visibility, but does not retain the discarded IP, raw request, or payload. This is intentional and is not a claim of global low-and-slow botnet detection.


## v0.7.1 boundary

The experimental mmap ring has a strict SPSC ownership contract. It must not be exposed to multiple producers or consumers without a real synchronization design. Count-Min Sketch values are approximate and may over-count because of hash collisions; they must not be treated as authoritative identity reputation. Half-life decay is exponential decay, not a Bayesian posterior model.

Agentix v0.7.1 does not claim XDP/eBPF enforcement, io_uring zero-copy telemetry, or kernel-level packet drops. The existing nftables actuator remains the only production enforcement path.

## v0.7.3 real-host boundaries

- `system_load` is operational telemetry only. It never creates an attacker actor, reputation score, or firewall action.
- Successful SSH logins are informational. Only the SSH failure threshold emits `ssh_bruteforce`.
- Runtime status is written by the daemon to an atomically replaced JSON file and includes process PID, liveness-compatible timestamp, listener health, storage guard counters, ghost admission counters, and firewall outstanding work. CLI/report diagnostics read that daemon snapshot instead of pretending a newly opened database connection is the running process.
- `max_active_bans` is enforced against persisted active bans plus queued/in-flight firewall requests. The firewall completion mailbox is separately bounded.
- `RATE_LIMIT` is a decision state in v0.7.3, not a generic kernel/app traffic shaper. No claim of actual packet throttling should be made from this label alone.
- Behind a CDN or reverse proxy, the observed visitor IP and the source IP visible to local nftables can differ. Local firewall rules therefore cannot be assumed to block a proxied visitor. Enforcement must happen at the layer that actually sees that visitor identity.
- The systemd unit uses a service watchdog in addition to the Agentix runtime status file. The application sends `READY=1` once initialization has completed and regular `WATCHDOG=1` heartbeats while the main loop is healthy.

These controls harden the local failure modes. They do not turn Agentix into a WAF, EDR, upstream DDoS service, or global identity system.

## v0.8.0 MCP security boundary

The MCP gateway is an observation interface, not an execution interface. It reads the daemon's atomically written runtime status and exposes bounded aggregate state only.

The gateway must remain loopback-only unless an authenticated and authorized reverse proxy is placed in front of it. The systemd unit intentionally binds to `127.0.0.1:8765` and has no `CAP_NET_ADMIN`.

The gateway must not be extended to forward arbitrary tool arguments to shell commands, filesystem paths, Git repositories, firewall operations, or raw Agentix event sockets without a separate threat model and capability design.

### Kernel hardening boundary

Linux eBPF LSM, Landlock, and seccomp are useful enforcement primitives, but they are not interchangeable and are not universal drop-in sandbox guarantees. eBPF LSM programs require kernel support and privileged loading/attachment; Landlock is a self-restricting, additive sandbox whose supported ABI/features must be detected at runtime; seccomp reduces syscall surface but the kernel documentation explicitly states that syscall filtering alone is not a complete sandbox.

Therefore v0.8.0 does not claim that these mechanisms are installed, active, or capable of fully isolating arbitrary AI agents on every Linux host.

## v0.8.0 Python MCP and native validator boundary

### Python MCP STDIO server

In addition to the Go gateway, Agentix v0.8.0 exposes a Python MCP STDIO interface (`mcp/`) for AI agents. The interface is read-only. It can inspect runtime status, an actor by IP, and aggregate deterministic patterns.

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

### Native code boundary

The Go native validator accepts bounded JSON event records and emits validated records. It does not make reputation decisions or perform firewall operations. A native component benchmark must not be interpreted as end-to-end security-agent capacity.

### Kernel features

v0.8.0 does not claim production eBPF LSM, XDP, Landlock or seccomp enforcement. Linux provides these mechanisms, but a safe product integration requires a concrete kernel ABI policy, verifier/load tests, capability model, rollback path, kernel matrix and end-to-end measurements.

Landlock adds process-scoped restrictions, eBPF LSM can implement runtime MAC/audit policies, and seccomp restricts the syscall surface. None of these facts by themselves establish a fixed latency or complete host isolation.

### Existing boundaries retained

- enforcement remains disabled by default;
- temporary bans only;
- no automatic subnet bans;
- allowlist and reserved-address checks remain authoritative;
- bounded queues and bounded state remain mandatory;
- telemetry can be dropped under saturation rather than block the protected application;
- raw request bodies and raw headers are not persisted by the Honey path;
- sensitive source code, secrets and payloads must remain inside Sentinel and must not be sent to external observability/OTel.

### Remote MCP

Do not expose the local STDIO MCP server through an ad-hoc HTTP bridge. A future remote Agentix interface should use the current MCP Streamable HTTP transport with explicit authorization and origin/host protections. Legacy HTTP+SSE is not the target for new deployments.
