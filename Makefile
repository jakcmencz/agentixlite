PYTHON ?= python3
GO ?= go
GOBUILD = CGO_ENABLED=0 GOOS=linux $(GO) build -trimpath -buildvcs=false -ldflags='-s -w'

.PHONY: test compile smoke benchmark install mcp-test mcp-race mcp-build native-build binaries

test:
	$(PYTHON) -m pytest -q

compile:
	$(PYTHON) -m compileall -q agentix honey_api mcp tools

smoke:
	$(PYTHON) tools/smoke.py

benchmark:
	$(PYTHON) tools/benchmark.py --actors 100000 --events 100000

install:
	sudo bash deploy/setup.sh

# Go MCP gateway (read-only, loopback HTTP + STDIO)
mcp-test:
	cd go-gateway && $(GO) test ./...

mcp-race:
	cd go-gateway && $(GO) test -race ./...

mcp-build:
	cd go-gateway && GOARCH=amd64 $(GOBUILD) -o ../bin/agentix-mcp-linux-amd64 .
	cd go-gateway && GOARCH=arm64 $(GOBUILD) -o ../bin/agentix-mcp-linux-arm64 .

# Native event validator (outside the decision/firewall path)
native-build:
	cd native && GOARCH=amd64 $(GOBUILD) -o agentix-native-fastpath .
	cd native && GOARCH=arm64 $(GOBUILD) -o agentix-native-fastpath-arm64 .

binaries: mcp-build native-build
