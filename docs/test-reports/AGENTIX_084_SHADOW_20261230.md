# Agentix Lite 0.8.4 | Shadow Mode observations

Baseline [26b07d4](https://github.com/jakcmencz/agentixlite/commit/26b07d4f5cb1f7b1aa257c33b9eaabbdc2a9ce40) · 30 December 2026 · initial evidence pending the four-hour runs

## Scope

Agentix runs in user space on Linux. It uses kernel-provided Unix datagram credentials and can manage nftables. The release supplies neither a VPN tunnel nor its own kernel. These tests use disposable hosts, generated event records, local read-only tool requests and Shadow Mode. No external traffic generation, production deployment, or live enforcement.

## Completed checks

- [Baseline run](https://github.com/jakcmencz/agentixlite/actions/runs/52816993901) passed on Linux 7.0.0-1024-azure x86_64. The Python suite passed 154 tests with a Starlette TestClient deprecation warning. The npm suite passed 5 tests. Go vet, the gateway race test and native build passed. Both gateway and validator binaries matched clean builds for amd64 and arm64 using Go 1.23.2.
- Linux accepted the nftables configuration in an isolated network namespace. The job checked and loaded the rules and listed the two sets and both filter hooks. This checks kernel integration only. It supplies no packet filtering throughput or live blocking evidence.
- [Ubuntu 22 lifecycle step](https://github.com/jakcmencz/agentixlite/actions/runs/52817687778/job/163495198738) passed three planned start/stop cycles. Checks covered local notification messages (READY and WATCHDOG using a simulated receiver), a valid event on each start, an expected missing-receiver count during each gap, Go health transitions and final SQLite integrity.

## Two reproducible observations from an isolated Python 3.12 environment

1. **Startup state.** With a fresh temporary configuration and Unix datagrams unavailable in the test environment, the daemon exited with a permission error while constructing the event emitter. The raw runtime snapshot still said `running`. The Python status tool correctly reported `stale`. The initial snapshot in `agentix/engine.py` precedes listener readiness and the emitter is constructed before the cleanup block in `agentix/main.py`. Use a starting state until listeners are ready, include all initialized resources in cleanup, and test that unsuccessful startup never leaves a running snapshot. This is a startup reporting issue. No such restriction was observed on the hosted Linux runners.
2. **Read-only status.** In an empty temporary directory containing only a redirected config, a single Python STDIO `agentix_status` returned `unknown` and created `agentix.db` and `fingerprint.key`. The status tool opens the regular storage constructor through `agentix.cli._storage`. Separate observation from initialization, return an explicit unavailable state for absent data, and test reads against an empty directory and an active WAL database. Keep schema creation and key creation in the owning daemon. No firewall operation was observed.

## Endurance evidence to collect

| Run | What it measures |
| --- | --- |
| [Linux and desktop](https://github.com/jakcmencz/agentixlite/actions/runs/52817213924) | Ubuntu 24 AMD64 and ARM64 run the daemon with test-only paths and local sender UID. Native Windows and macOS Go builds use synthetic status snapshots. |
| [Additional hosts](https://github.com/jakcmencz/agentixlite/actions/runs/52817687778) | Ubuntu 22 with planned restarts before the long session, and a Windows ARM gateway build. |
| [Mobile](https://github.com/jakcmencz/agentixlite/actions/runs/52817503657) | Android API 29, 33 and 35 clients use ADB reverse to a Linux gateway. Simulated iPhone and iPad clients use the macOS gateway and synthetic status. No physical device or vendor firmware coverage. |

Linux workload alternates target rates of 25, 100, 225 and 50 local events/s every two minutes. These are scheduled rates, not measured throughput. Clients exercise Python STDIO on Linux plus Go STDIO and loopback HTTP. The harness records per-minute samples of resident memory, cumulative CPU seconds, file descriptors or handles, thread counts, MCP latency and status counters. The Windows process-liveness signal is recorded separately when unconfirmed. Compare raw counts and duration before accepting any run. Mobile clients have independent request and error counters. Host memory does not measure phone battery use or temperature.

Four hours on hosted runners cannot establish long-term behavior on a production VPS. Keep real-host validation separate as described in [VPS_SHADOW_MODE.md](../../VPS_SHADOW_MODE.md).
