PYTHON ?= python3

.PHONY: test compile smoke benchmark install

test:
	$(PYTHON) -m pytest -q

compile:
	$(PYTHON) -m compileall -q agentix honey_api tools

smoke:
	$(PYTHON) tools/smoke.py

benchmark:
	$(PYTHON) tools/benchmark.py --actors 100000 --events 100000

install:
	sudo bash deploy/setup.sh


# v0.8.0 agent-facing gateway
mcp-test:
	cd mcp && go test ./...

mcp-race:
	cd mcp && go test -race ./...

mcp-build:
	cd mcp && CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags='-s -w' -o ../bin/agentix-mcp-linux-amd64 .
