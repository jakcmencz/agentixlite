# Agentix Lite Sentinel v0.8.4

A deliberately small deterministic defensive Linux host guard with bounded telemetry.

## Repository layout

There is **one** Python security core. Both agent interfaces are read-only adapters on top of it; neither can make or change a security decision.

| Path | What it is |
|---|---|
| `agentix/`, `honey_api/`, `config.toml` | Python security core: sensors, detection, reputation, SQLite state, nftables control. The only decision authority. |
| `mcp/` | Python MCP STDIO server (`agentix-mcp`, `agentix mcp`). Tools: `agentix_status`, `agentix_actor`, `agentix_patterns`. |
| `go-gateway/` | Go MCP gateway source (STDIO + loopback Streamable HTTP). Tools: `agentix_status`, `agentix_health`, `agentix_shadow_summary`. |
| `bin/agentix-mcp-linux-amd64` | Linux x86-64 Go MCP gateway build, selected by the installer. |
| `bin/agentix-mcp-linux-arm64` | Linux ARM64 Go MCP gateway build, selected by the installer. |
| `npm/` | npm package `agentixlite`: Node launcher that runs the committed gateway binary after a SHA256 check (`npx agentixlite`). |
| `native/` | Optional Go event validator plus x86-64/ARM64 builds. Benchmarks only; outside the decision and firewall path. |
| `deploy/`, `systemd/`, `tools/` | Installer, systemd units, nftables preflight, smoke/benchmark tools, `tools/shadow_observe.py` for real-host Shadow Mode measurement ([`VPS_SHADOW_MODE.md`](VPS_SHADOW_MODE.md)). |
| `tests/` | pytest suite for the core and the Python MCP server (`go-gateway/main_test.go` covers the Go gateway). |
| `docs/` | `AGENT_MCP.md`, release test reports. |

Until v0.8.0 the two interfaces were shipped as two separate trees (`go-gateway/` and `python-server/`), each with its own copy of the core. They were merged into this layout; the core code was identical apart from the `agentix mcp` CLI subcommand, which is kept.


## Current release: v0.8.4

v0.8.4 expands the `agentixlite` npm package documentation (`npm/README.md`) with a beginner-friendly overview, Linux VPS Shadow Mode setup steps, AI client configs, and troubleshooting, while keeping the Python security core and read-only MCP surface unchanged. Automatic enforcement remains disabled by default. Local regression tests and reproducible builds pass; real-VPS validation is still outstanding. See [`CHANGELOG.md`](CHANGELOG.md).

## v0.8.3: official MCP Registry metadata and release workflow

v0.8.3 adds official MCP Registry metadata (`server.json`, `mcpName` in `npm/package.json`) and automated GitHub Release + MCP Registry publishing workflow for the `github.com/jakcmencz/agentixlite` mirror, while keeping the Python security core and read-only MCP surface unchanged. Automatic enforcement remains disabled by default. Local regression tests and reproducible builds pass; real-VPS validation is still outstanding. See [`CHANGELOG.md`](CHANGELOG.md).

## v0.8.2: deployment hardening and architecture-aware MCP gateway

v0.8.2 hardens deployment and runtime observability while keeping the Python security core authoritative. It adds architecture-aware Linux AMD64 and ARM64 Go MCP binaries, fail-closed nftables reconciliation, explicit MCP enforcement status, and richer Shadow Observer diagnostics. Automatic enforcement remains disabled by default. Local regression tests and reproducible builds pass; real-VPS validation is still outstanding. See [`CHANGELOG.md`](CHANGELOG.md).

## v0.8.0: agent interfaces

v0.8.0 added two read-only agent-facing MCP interfaces, a Go gateway and a Python STDIO server (see [v0.8.0: Agent Network Interface](#v080-agent-network-interface)), plus an optional native Go event validator. The Python detection, reputation, storage and nftables core remains the authoritative security path. Automatic enforcement remains disabled by default.

The target is a real-host Shadow Mode deployment, followed by measured 24-hour and seven-day operation. Passing the local test suite does not by itself certify the target kernel, nftables, Docker Engine, reverse proxy, or Internet traffic behavior.

## v0.7.3: deployment candidate

v0.7.3 was the deployment candidate for the first real Linux VPS Shadow Mode run. It hardened the runtime boundary rather than adding another speculative architecture layer. Automatic enforcement remained disabled by default.

The release focuses on sensor trust, bounded overload behavior, safe UNIX socket lifecycle, firewall completion correctness, runtime status, systemd dependency/quoting correctness, and deploy/smoke tooling. The experimental v0.7.1 Count-Min Sketch and mmap SPSC components remain outside the production ingest path.

## v0.7.1 statistical hardening

This release adopts a small, testable subset of the ideas explored for a hypothetical v7 architecture:

- optional exponential reputation decay with a configurable half-life; the default remains the v0.6.x linear decay for compatibility;
- a fixed-memory Count-Min Sketch primitive for approximate frequency observations; it does not replace exact actor state and is not used to make an automatic ban decision by itself;
- an experimental mmap SPSC ring buffer for one-producer/one-consumer local experiments. It is **not** the production ingest path and is not a lock-free multi-producer queue;
- the existing bounded queues, SQLite WAL guard, nftables actuator, IPv6 ghost controls and Shadow Mode remain the production path.

The release deliberately does **not** claim XDP/eBPF packet dropping, io_uring zero-copy telemetry, Bayesian inference, or a 50 MiB hard RSS guarantee. Those require kernel-level implementations and measurements on a real Linux host.


## v0.6.5 changes

v0.6.5 was a Shadow Mode hardening release. It added a SQLite-native hot-path WAL guard so storage shedding does not depend solely on periodic filesystem size checks, and locked down the bounded-counter contract against attacker-controlled pattern names.

- WAL hard-limit guard uses `PRAGMA wal_checkpoint(NOOP)` to observe SQLite WAL frame count without performing a checkpoint.
- Guard runs every 32 committed writes by default, with storage shedding before the next write once the hard limit has been observed.
- Filesystem `stat()` checks remain the slower second layer for physical `.db/-wal/-shm` footprint and maintenance.
- Guard telemetry is exposed through checkpoint status/report/CLI.
- Arbitrary `hinted_pattern` values never become `pattern_counts` keys. Pattern names remain a closed set produced by the deterministic classifier.
- Added adversarial tests for long-lived readers, WAL pressure, arbitrary hints, and bounded in-memory pattern state.

## v0.6.4 changes

This release makes bounded forgetting observable without retaining the forgotten identities. Daily reports now expose:

- `ghost_low_signal_dropped`: actors intentionally not promoted to ghost state because their signal was below the admission threshold
- `ghost_rate_limited`: ghost promotions refused by the per-minute admission bound

These are aggregate counters only. Agentix still does not retain every low-signal source and does not attempt global botnet correlation.

Release date: `2026-09-28` (UTC).

## v0.6.3 changes

### 1. Cheaper subnet-key derivation

The pattern engine still groups IPv4 events at `/24` and IPv6 events at `/64`. Instead of constructing a full `ip_network` object for every event, it derives the network address with integer masks and then formats the result. The semantics are unchanged; the per-event object work is smaller.

The implementation deliberately does **not** parse IPv6 by splitting text on colons. IP address parsing remains delegated to Python's `ipaddress` module, so compressed IPv6 forms and canonical formatting keep their normal semantics.

### 2. One fewer SQLite lookup in the common path

The engine already fetched the actor row to obtain the current score. v0.6.3 passes that row into `Storage.record_patterns()` instead of making the storage method fetch the same actor a second time. The storage method still returns the post-write row used by decision logic.

This is a hot-path optimization only. It does not remove capacity checks, transactions, pattern accounting, or the final row read required by the decision step.

### 3. Benchmark tracing is now explicit

`tools/benchmark.py` now runs throughput workloads without `tracemalloc` by default. The benchmark still reports process RSS. Heap tracing is available with:

```bash
python3 tools/benchmark.py --actors 20000 --events 20000 --trace-memory
```

This separation matters because allocation tracing can materially change the runtime of a large Python workload. Large throughput numbers should measure the program, not the profiler attached to it.

## Security boundaries retained from v0.6.2

- enforcement defaults to `false`
- automatic bans are temporary
- no automatic subnet banning
- IPv6 ghost fingerprints aggregate by the configured prefix, default `/64`
- restored ghost reputation is capped below the normal ban threshold
- low-signal one-shot actors may be deliberately forgotten
- ghost admission is bounded per process minute
- WAL/SQLite storage has explicit hard guardrails and storage shedding
- normal checkpointing uses PASSIVE; stronger checkpoint modes are reserved for maintenance/shutdown
- firewall request and completion state are bounded
- telemetry may be dropped during saturation rather than block the protected application
- raw request bodies and raw headers are not persisted
- the Honey container has no Docker socket

These are guardrails, not DDoS-resistance or production-capacity guarantees.

## Benchmarks actually run for v0.6.3

Pattern workload:

```text
100,000 actors
100,000 events
11.151 s
8,968.0 events/sec
process max RSS: 126.8 MiB
SQLite after checkpoint: 12,820,480 bytes
```

Health/no-pattern workload:

```text
100,000 actors
100,000 events
3.686 s
27,126.1 events/sec
process max RSS: 126.5 MiB
SQLite after checkpoint: 10,813,440 bytes
```

Memory diagnostic run:

```text
20,000 actors
20,000 events
--trace-memory
6.170 s
3,241.6 events/sec
Python heap peak: 10.2 MiB
process max RSS: 117.7 MiB
```

These are observations from one Linux environment. They are useful for regression detection and relative comparisons, not production capacity claims.

## Why the benchmark changed

The v0.6.2 throughput benchmark enabled `tracemalloc` during the large run. In this sandbox, the 100k traced workload did not complete within the available runtime. The same v0.6.2 code with tracing disabled completed 100k pattern events in 12.561 s at 7,961.1 events/sec.

v0.6.3 therefore makes tracing opt-in. This does not hide memory diagnostics. It separates the throughput experiment from the allocation-profiler experiment.

## What the profiler told us

A cProfile run on the v0.6.2 hot path showed the largest visible costs around:

- pattern classification
- SQLite connection `execute()` calls
- repeated `ipaddress` construction
- the actor lookup path

The ghost HMAC operation was not a dominant cost in the normal 100k actor-present workload because ghost fingerprinting is primarily used during actor eviction/ghost lookup, not for every ordinary event.

v0.6.3 therefore keeps HMAC-SHA256 rather than replacing the security-sensitive fingerprint contract solely to make a benchmark prettier. Python's `hashlib` does provide keyed BLAKE2, which is useful in other contexts, but changing the fingerprint algorithm would create compatibility and migration questions that are larger than the measured performance problem.

## Real-world next step

The next meaningful test is still a real Debian/Ubuntu VPS in Shadow Mode:

```text
Internet
   |
Nginx/Caddy/CDN (if used)
   |
Honey API + SSH/honeypot sensors
   |
Agentix bounded core
   |
SQLite + nftables (enforcement disabled initially)
```

Observe for seven days:

- real actor/ghost counts
- IPv6 prefix collision patterns
- database and WAL size
- checkpoint attempts, partial progress, busy state and recovery
- storage shedding
- firewall shedding and applied actions
- transport drops
- RSS and CPU
- restart count
- correlation with the real reverse proxy/application logs

The result of that run should decide the next functional release.

## Verification

Release records: [`docs/test-reports/`](docs/test-reports/) (`V0.8.1_TEST_REPORT.txt`, `V0.8.0_TEST_REPORT.txt` and earlier `V0.7.x` records). The v0.8.0 records were produced on the two original release trees before they were merged into this single tree.

Local suite (the same commands run in GitLab CI, see `.gitlab-ci.yml`):

```bash
python3 -m pytest -q
make mcp-test mcp-race          # Go MCP gateway
(cd go-gateway && go vet ./...)
make binaries                   # rebuild bin/ and native/ with -trimpath -buildvcs=false
```

CI additionally rebuilds all three committed binaries with Go 1.23.2 and fails if any of them differs byte for byte from the committed file.

## Status

v0.8.0 is a bounded, tested prototype suitable for the first real-host Shadow Mode phase, with a read-only agent (MCP) interface. It is not a claim of carrier-grade filtering, universal bot attribution, or protection against arbitrary volumetric DDoS traffic.


## v0.7.3: real-host hardening

v0.7.3 focuses on the path that must survive contact with a real Linux host. It adds kernel-authenticated UNIX sender credentials, separates Honey-only and host-critical socket directories, makes system-load telemetry operational-only, removes the SSH-success-to-bruteforce fallback, hardens malformed SSH input handling, applies `max_active_bans` to active plus queued/in-flight enforcement work, publishes daemon-owned runtime status, and enables a systemd watchdog.

The experimental v0.7.1 mmap SPSC ring and Count-Min Sketch remain outside the production ingest path. v0.7.3 does not claim XDP/eBPF packet drops or generic zero-copy networking.

## v0.8.0: Agent Network Interface

Agentix v0.8.0 adds a small Go-based MCP gateway while keeping the existing Python detection/enforcement core authoritative.

### Why hybrid instead of a full rewrite?

The previous release is already bounded and heavily tested. Rewriting reputation, storage, transport, and nftables control simultaneously would create two security implementations and make it harder to prove that the new implementation is equivalent. Rust has real advantages for memory safety and avoiding a tracing garbage collector, but those facts do not by themselves establish a deterministic latency budget. The Rust documentation confirms memory safety without a garbage collector, while Linux documentation makes clear that kernel mechanisms such as eBPF LSM and Landlock have kernel-version and policy boundaries. See the project test report for measured Agentix values.

The v0.8.0 boundary therefore places the new language where it creates immediate value: the agent-facing protocol edge.

### Go MCP gateway (`go-gateway/`)

Reference binary:

```text
/opt/agentix/bin/agentix-mcp-linux-amd64
```

Local HTTP endpoint:

```text
http://127.0.0.1:8765/mcp
```

Health endpoint:

```text
http://127.0.0.1:8765/health
```

STDIO mode:

```bash
AGENTIX_MCP_TRANSPORT=stdio \
AGENTIX_STATUS_PATH=/run/agentix/status.json \
/opt/agentix/bin/agentix-mcp-linux-amd64
```

The gateway exposes only read-only telemetry summaries. It does not expose raw payloads, source code, secrets, or per-IP actor data. This preserves the Agentix boundary that sensitive content stays inside the host.

### MCP tools

- `agentix_status`
- `agentix_health`
- `agentix_shadow_summary`

There is deliberately no `ban`, `block`, `execute`, `shell`, `write_file`, or configuration mutation tool.

### Production boundary

v0.8.0 is suitable for a real host as an additive MCP/agent interface while enforcement remains in Shadow Mode. The next performance migration should be evidence-driven: benchmark the complete path on a real VPS, identify the dominant latency/CPU allocation, then move only that hot path to Rust or another lower-level implementation.

### Python MCP server (STDIO)

Agentix now exposes a local read-only MCP server over STDIO:

```bash
agentix-mcp --config /opt/agentix/config.toml
```

or:

```bash
agentix --config /opt/agentix/config.toml mcp
```

The server implements the modern MCP `2026-07-28` discovery/tools flow and retains the `2025-11-25` initialize response for legacy clients. The available tools are read-only:

- `agentix_status`
- `agentix_actor`
- `agentix_patterns`

MCP tool calls cannot enable enforcement, ban an IP, change configuration, or execute shell commands. This is deliberate: the first Agentix agent interface is an observation surface, not an autonomous actuator.

MCP's current 2026-07-28 protocol is stateless and replaces the older initialization/session model with `server/discover`; Streamable HTTP is the current remote transport while SSE is legacy. Agentix v0.8.0 uses STDIO first because it keeps the local trust boundary explicit. 

### Native event validator

`native/agentix-native-fastpath` validates bounded event JSON using Go's standard library. It is supplied for native-path experiments and reproducible benchmarks. It does not make reputation or firewall decisions.

Observed benchmark on this build host, 100,000 JSONL events with validation and JSONL output:

```text
Go native validator:    0.27 s, 7.9 MB RSS
Python equivalent:      1.09 s, 92.2 MB RSS
```

This is a component benchmark, not an Agentix throughput guarantee. IPC, SQLite, nftables, queueing and the decision engine are outside this measurement.

Rust remains a candidate for a later measured hot-path implementation. v0.8.0 does not claim that Rust, eBPF, XDP, Landlock or seccomp automatically provide a fixed latency or memory number. Linux eBPF LSM and Landlock are real kernel security mechanisms, but their deployment semantics and performance depend on the kernel, hooks, policy and workload. 

## License

Licensed under the [Apache License, Version 2.0](LICENSE).

Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing permissions and limitations under the License.
