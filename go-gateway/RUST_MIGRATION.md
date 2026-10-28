# Agentix v0.8.0 Rust migration boundary

Agentix v0.8.0 deliberately does **not** claim that the existing security core was rewritten in Rust.

## Why

The 0.7.3 core already has bounded queues, bounded state, SQLite guards, explicit firewall completion handling, credential-authenticated UNIX ingress, and 99 regression tests. A simultaneous language rewrite would create a second implementation of security policy and make equivalence harder to prove.

Rust is a strong candidate for a future measured hot path. Rust ownership provides memory-safety guarantees without a garbage collector, but Rust itself does not guarantee a particular p99 latency, scheduler behavior, syscall latency, allocator behavior, or network latency.

## Migration rule

Move a component to Rust only when all of these are true:

1. a real-host profile identifies it as a meaningful CPU or latency bottleneck;
2. the security contract can be expressed independently of Python implementation details;
3. the new implementation has differential tests against the Python reference;
4. adversarial tests cover queue exhaustion, malformed input, shutdown, restart, and storage pressure;
5. measured end-to-end behavior improves without increasing resource risk;
6. the old implementation can remain available as a reference during migration.

## Likely first Rust candidate

The first candidate is the deterministic event classification/reputation hot path, not SQLite, nftables, or the MCP gateway. These components have clearer CPU-bound boundaries and can be differentially tested.

The migration should initially run in shadow comparison:

```text
incoming event
      |
      +---- Python reference ----+
      |                           |
      +---- Rust candidate ------+--> decision equivalence
```

Only after the two implementations agree on a sufficiently large adversarial corpus should the Rust path become authoritative.
