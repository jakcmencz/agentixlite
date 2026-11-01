# Agentix native fast-path

This directory contains a small Go validator used for native-path experiments and reproducible component benchmarks.

It is intentionally **not** part of the Agentix decision or firewall enforcement path in v0.8.0. That boundary prevents a benchmark optimization from silently becoming a new security dependency.

Build:

```bash
go build -trimpath -ldflags='-s -w' -o agentix-native-fastpath .
```

The source is the portability authority. Release archives may include prebuilt Linux targets when available.
