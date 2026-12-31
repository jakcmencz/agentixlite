# Agentix Lite 0.8.4 | Shadow Mode observations

Baseline [26b07d4](https://github.com/jakcmencz/agentixlite/commit/26b07d4f5cb1f7b1aa257c33b9eaabbdc2a9ce40) · 30–31 December 2026 · final review with two coverage gaps

## Scope

Agentix runs in user space on Linux. It uses kernel-provided Unix datagram credentials and can manage nftables. The release supplies neither a VPN tunnel nor its own kernel. These tests use disposable hosts, generated event records, local read-only tool requests and Shadow Mode. No external traffic generation, production deployment, or live enforcement.

## Completed checks

- [Baseline run](https://github.com/jakcmencz/agentixlite/actions/runs/52816993901) passed on Linux 7.0.0-1024-azure x86_64. The Python suite passed 154 tests with a Starlette TestClient deprecation warning. The npm suite passed 5 tests. Go vet, the gateway race test and native build passed. Both gateway and validator binaries matched clean builds for amd64 and arm64 using Go 1.23.2.
- Linux accepted the nftables configuration in an isolated network namespace. The job checked and loaded the rules and listed the two sets and both filter hooks. This checks kernel integration only. It supplies no packet filtering throughput or live blocking evidence.
- [Ubuntu 22 lifecycle step](https://github.com/jakcmencz/agentixlite/actions/runs/52817687778/job/163495198738) passed three planned start/stop cycles. Checks covered local notification messages (READY and WATCHDOG using a simulated receiver), a valid event on each start, an expected missing-receiver count during each gap, Go health transitions and final SQLite integrity.

## Two reproducible observations from an isolated Python 3.12 environment

1. **Startup state.** With a fresh temporary configuration and Unix datagrams unavailable in the test environment, the daemon exited with a permission error while constructing the event emitter. The raw runtime snapshot still said `running`. The Python status tool correctly reported `stale`. The initial snapshot in `agentix/engine.py` precedes listener readiness and the emitter is constructed before the cleanup block in `agentix/main.py`. Use a starting state until listeners are ready, include all initialized resources in cleanup, and test that unsuccessful startup never leaves a running snapshot. This is a startup reporting issue. No such restriction was observed on the hosted Linux runners.
2. **Read-only status.** In an empty temporary directory containing only a redirected config, a single Python STDIO `agentix_status` returned `unknown` and created `agentix.db` and `fingerprint.key`. The status tool opens the regular storage constructor through `agentix.cli._storage`. Separate observation from initialization, return an explicit unavailable state for absent data, and test reads against an empty directory and an active WAL database. Keep schema creation and key creation in the owning daemon. No firewall operation was observed.

## Endurance design

| Run | What it measures |
| --- | --- |
| [Linux and desktop](https://github.com/jakcmencz/agentixlite/actions/runs/52817213924) | Ubuntu 24 AMD64 and ARM64 run the daemon with test-only paths and local sender UID. Native Windows and macOS Go builds use synthetic status snapshots. |
| [Additional hosts](https://github.com/jakcmencz/agentixlite/actions/runs/52817687778) | Ubuntu 22 with planned restarts before the long session, and a Windows ARM gateway build. |
| [Mobile](https://github.com/jakcmencz/agentixlite/actions/runs/52817503657) | Android API 29, 33 and 35 clients use ADB reverse to a Linux gateway. The iPhone simulator used the macOS gateway and synthetic status. No physical device or vendor firmware coverage. |

Linux workload alternates target rates of 25, 100, 225 and 50 local events/s every two minutes. These are scheduled rates, not measured throughput. Clients exercise Python STDIO on Linux plus Go STDIO and loopback HTTP. The harness records per-minute samples of resident memory, cumulative CPU seconds, file descriptors or handles, thread counts, MCP latency and status counters. The Windows process-liveness signal is recorded separately when unconfirmed. Mobile clients have independent request and error counters. Host memory does not measure phone battery use or temperature.

Four hours on hosted runners cannot establish long-term behavior on a production VPS. Keep real-host validation separate as described in [VPS_SHADOW_MODE.md](../../VPS_SHADOW_MODE.md).

## Final results

**11 of 13 endurance profiles completed at least four hours.** The baseline was a separate 82-second job with [154 passing Python cases](https://github.com/jakcmencz/agentixlite/actions/runs/52816993901/artifacts/18267932930) and zero failures, errors or skips in JUnit. The desktop and mobile workflows ended in failure. Lifecycle and baseline succeeded. The last job finished at 00:26:23 UTC on 31 December. All jobs were attempt 1. No replacement run was found.

The [project version](https://github.com/jakcmencz/agentixlite/blob/26b07d4f5cb1f7b1aa257c33b9eaabbdc2a9ce40/pyproject.toml) is 0.8.4. Compared with the baseline, the four workflow commits add only workflow or test files. All 12 available ZIPs matched their GitHub SHA-256 digests and passed ZIP integrity checks. The review covered the corresponding job logs, minute records, mobile host logs, client counters and baseline XML. Artifact links expire under GitHub retention rules.

- [Desktop changes](https://github.com/jakcmencz/agentixlite/compare/26b07d4f5cb1f7b1aa257c33b9eaabbdc2a9ce40...0f87bafa6e78bd56656b45986a6333a5611de69d)
- [Mobile changes](https://github.com/jakcmencz/agentixlite/compare/26b07d4f5cb1f7b1aa257c33b9eaabbdc2a9ce40...8bb32224df3cdc30ab959345e6db49b4d479a3b4)
- [Lifecycle changes](https://github.com/jakcmencz/agentixlite/compare/26b07d4f5cb1f7b1aa257c33b9eaabbdc2a9ce40...a713ceb045fc775a5be177f11197dda1377529a2)
- [Baseline changes](https://github.com/jakcmencz/agentixlite/compare/26b07d4f5cb1f7b1aa257c33b9eaabbdc2a9ce40...e723368924c05077206dbaccc7d8da88bc2f9b79)

### Completed profiles

Elapsed seconds come from the last host checkpoint. Linux includes a seven-second drain. Mobile hosts were configured for 14,520 seconds to cover a 14,400-second client. Every non-mobile host recorded 240 checkpoints and each mobile host recorded 242. The calls column gives the count **per transport**. Each daemon row has Python STDIO, Go STDIO and Go HTTP. Each fixture row has only the two Go transports. Mobile client calls are additional.

| Job | Evidence | Host s | Processed | Candidates | Calls each | Windows health false |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| [Ubuntu 24 x64](https://github.com/jakcmencz/agentixlite/actions/runs/52817213924/job/163493579518) | [ZIP](https://github.com/jakcmencz/agentixlite/actions/runs/52817213924/artifacts/18284072988) | 14407.00 | 1,435,410 | 239 | 71,541 | — |
| [Ubuntu 24 ARM](https://github.com/jakcmencz/agentixlite/actions/runs/52817213924/job/163493579997) | [ZIP](https://github.com/jakcmencz/agentixlite/actions/runs/52817213924/artifacts/18285150981) | 14407.08 | 1,439,120 | 240 | 71,912 | — |
| [Ubuntu 22 x64](https://github.com/jakcmencz/agentixlite/actions/runs/52817687778/job/163495198738) | [ZIP](https://github.com/jakcmencz/agentixlite/actions/runs/52817687778/artifacts/18284178167) | 14407.16 | 1,439,240 | 240 | 71,924 | — |
| [Pixel 2 API 29](https://github.com/jakcmencz/agentixlite/actions/runs/52817503657/job/163494570512) | [ZIP](https://github.com/jakcmencz/agentixlite/actions/runs/52817503657/artifacts/18284682449) | 14527.12 | 1,442,820 | 242 | 72,564 | — |
| [Pixel 6 API 33](https://github.com/jakcmencz/agentixlite/actions/runs/52817503657/job/163494570492) | [ZIP](https://github.com/jakcmencz/agentixlite/actions/runs/52817503657/artifacts/18284983006) | 14527.19 | 1,441,460 | 241 | 72,292 | — |
| [Pixel 7 API 35](https://github.com/jakcmencz/agentixlite/actions/runs/52817503657/job/163494570417) | [ZIP](https://github.com/jakcmencz/agentixlite/actions/runs/52817503657/artifacts/18285270596) | 14527.10 | 1,442,795 | 242 | 72,559 | — |
| [Windows 2022](https://github.com/jakcmencz/agentixlite/actions/runs/52817213924/job/163493579833) | [ZIP](https://github.com/jakcmencz/agentixlite/actions/runs/52817213924/artifacts/18284965576) | 14400.06 | fixture | — | 71,665 | 47,776 |
| [Windows 2025](https://github.com/jakcmencz/agentixlite/actions/runs/52817213924/job/163493579884) | [ZIP](https://github.com/jakcmencz/agentixlite/actions/runs/52817213924/artifacts/18284412207) | 14400.03 | fixture | — | 71,773 | 47,848 |
| [Windows 11 ARM](https://github.com/jakcmencz/agentixlite/actions/runs/52817687778/job/163495199330) | [ZIP](https://github.com/jakcmencz/agentixlite/actions/runs/52817687778/artifacts/18284152676) | 14400.02 | fixture | — | 71,908 | 47,938 |
| [macOS 15 ARM](https://github.com/jakcmencz/agentixlite/actions/runs/52817213924/job/163493579945) | [ZIP](https://github.com/jakcmencz/agentixlite/actions/runs/52817213924/artifacts/18290885450) | 14400.19 | fixture | — | 50,956 | — |
| [iPhone simulator](https://github.com/jakcmencz/agentixlite/actions/runs/52817503657/job/163494570027) | [ZIP](https://github.com/jakcmencz/agentixlite/actions/runs/52817503657/artifacts/18285901070) | 14520.14 | fixture | — | 49,559 | — |

- **Six Linux daemons.** Sent, received, queued and processed counters agreed at the end of each run, totaling 8,640,845 events. No reported drops, invalid records, processing errors or shedding. There were 1,444 synthetic candidates, zero bans and zero applied rules. Matching counts do not prove unique delivery. Each daemon exited cleanly with a stopped snapshot and SQLite integrity_check returned ok. The largest sampled WAL was 292,552 bytes. Crash recovery and sustained disk pressure remain untested.
- **Host MCP.** 1,930,098 calls passed the harness checks with zero recorded call exceptions. Windows explicitly tolerates a false health result when the status is fresh and running. All 143,562 Windows health calls returned false under that exception. The fixture PID belongs to the test process. This limits the meaning of a green Windows job.
- **Incomplete profiles.** [macOS 26 Intel](https://github.com/jakcmencz/agentixlite/actions/runs/52817213924/job/163493579888) failed after 3 h 04 min 49 s of job time. Build passed and the read step started at 18:52:55 UTC with no recorded end. [iPad](https://github.com/jakcmencz/agentixlite/actions/runs/52817503657/job/163494570418) was cancelled after 3 h 08 min 10 s with no runner name or steps. Neither duration represents verified workload time. Both log downloads returned 404 BlobNotFound and neither job produced an artifact. Root causes remain unknown. No build or emulator failure was established to justify a replacement. Neither job proves a product crash.

### Host resources

Each cell gives **peak sampled RSS in MiB / cumulative CPU seconds** for one process. CPU is user plus system time. Minute samples can miss short spikes. The daemon used about 1.13–2.12% of one logical CPU on average. Its first-to-last RSS increase was below 1 MiB on each host. Longer runs are needed to assess slow growth.

| Host | Daemon | Python MCP | Go STDIO | Go HTTP |
| --- | ---: | ---: | ---: | ---: |
| Ubuntu 24 x64 | 25.88 / 304.76 | 22.98 / 84.80 | 12.57 / 43.92 | 13.83 / 34.32 |
| Ubuntu 24 ARM | 24.64 / 162.98 | 21.65 / 66.35 | 12.40 / 23.94 | 13.25 / 27.15 |
| Ubuntu 22 x64 | 24.46 / 264.67 | 24.60 / 84.83 | 12.39 / 43.78 | 13.26 / 34.01 |
| Pixel 2 API 29 | 26.29 / 212.76 | 22.84 / 65.14 | 12.95 / 37.51 | 13.84 / 36.97 |
| Pixel 6 API 33 | 25.93 / 281.67 | 22.96 / 84.69 | 12.72 / 44.14 | 14.12 / 45.28 |
| Pixel 7 API 35 | 25.97 / 215.53 | 22.98 / 78.12 | 12.70 / 40.34 | 13.89 / 41.15 |
| Windows 2022 | — | — | 12.77 / 45.89 | 14.02 / 31.67 |
| Windows 2025 | — | — | 14.38 / 55.38 | 15.61 / 55.48 |
| Windows 11 ARM | — | — | 12.45 / 26.03 | 14.02 / 36.91 |
| macOS 15 ARM | — | — | 11.48 / 36.49 | 12.86 / 37.72 |
| iPhone simulator | — | — | 9.44 / 21.01 | 11.53 / 35.22 |

### Latency in milliseconds

Each cell gives **median of window p95 / highest window p95 / slowest call**. Only window summaries are available. A pooled p95 cannot be reconstructed. The harness uses a monotonic timer. Quantized 0 and 16 ms readings on Windows Server limit comparisons. A zero reading does not imply instantaneous service.

| Host | Python STDIO | Go STDIO | Go HTTP |
| --- | ---: | ---: | ---: |
| Ubuntu 24 x64 | 97.121 / 236.522 / 1028.691 | 0.332 / 0.356 / 2.179 | 0.863 / 0.934 / 15.092 |
| Ubuntu 24 ARM | 2.521 / 4.813 / 368.88 | 0.314 / 0.354 / 1.361 | 0.694 / 0.73 / 16.023 |
| Ubuntu 22 x64 | 13.119 / 208.865 / 1371.22 | 0.322 / 0.346 / 1.916 | 0.834 / 0.878 / 3.048 |
| Pixel 2 API 29 | 1.63 / 1.875 / 10.68 | 0.326 / 0.383 / 5.786 | 0.782 / 1.036 / 25.62 |
| Pixel 6 API 33 | 51.861 / 192.669 / 821.525 | 0.332 / 0.949 / 6.339 | 0.853 / 2.117 / 310.489 |
| Pixel 7 API 35 | 3.071 / 48.537 / 490.255 | 0.307 / 1.197 / 9.841 | 0.837 / 2.742 / 30.311 |
| Windows 2022 | — | 0 / 15 / 16 | 16 / 16 / 94 |
| Windows 2025 | — | 0 / 15 / 78 | 16 / 16 / 141 |
| Windows 11 ARM | — | 0.473 / 0.514 / 18.06 | 24.697 / 25.698 / 41.707 |
| macOS 15 ARM | — | 1.014 / 1.677 / 360.919 | 2.192 / 2.968 / 24.556 |
| iPhone simulator | — | 4.202 / 16.26 / 753.804 | 4.11 / 19.597 / 544.35 |

### Mobile client measurements

All four readers completed their four-hour loops with 114,740 successful local HTTP shadow-summary calls and zero reported errors. Each recorded 239 complete minute summaries plus a final count. Android used a real Linux daemon on the host. The iPhone simulator used a macOS fixture. The mobile devices did not run the daemon.

| Client | Calls | Median minute p95 (ms) | Highest minute p95 (ms) |
| --- | ---: | ---: | ---: |
| Pixel 2 API 29 | 28,791 | 3 | 5 |
| Pixel 6 API 33 | 28,793 | 3 | 7 |
| Pixel 7 API 35 | 28,793 | 3 | 16 |
| iPhone simulator | 28,363 | 10.832 | 48.272 |

## Recommended changes in priority order

1. **P1 — Startup state and cleanup.** Implement observation 1 above. Test both successful readiness and early failure. Verify raw status and the MCP view agree after cleanup.
2. **P1 — Read-only MCP.** Implement observation 2 above. Verify no file, key or schema creation on an empty path and correct reads with a concurrent WAL writer.
3. **P1 — Windows health semantics.** [processAlive](https://github.com/jakcmencz/agentixlite/blob/26b07d4f5cb1f7b1aa257c33b9eaabbdc2a9ce40/go-gateway/main.go) relies on signal zero. Test a known live and exited process on Windows, use an OS-specific check and distinguish unavailable PID evidence from a confirmed exit. Keep status freshness separate. Require the expected health result in CI.
4. **P2 — Python MCP latency.** Ubuntu 24 x64 showed a 97.121 ms median window p95 versus 2.521 ms on ARM. Ubuntu 22 saw a 1,371.22 ms maximum. Instrument each tool and time storage opening, reads, close and scheduling separately before optimizing. The current mixed samples cannot assign a cause. Use a high-resolution elapsed timer and retain histograms on all hosts.
5. **P2 — Preserve partial evidence.** Upload intermediate checkpoints while keeping a continuous workload, record runner assignment and mark missing intervals explicitly. Keep incomplete runs out of totals. Retain the final reconciliation and SQLite checks. Refresh the actions that emitted Node 20 warnings and address the baseline TestClient warning separately.

Physical devices, OEM firmware, iPad, a complete Intel Mac session, client energy and thermal behavior, a production VPS, real network throughput and enforcement remain unverified. These results cover functional reliability in Shadow Mode only.
