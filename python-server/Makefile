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
