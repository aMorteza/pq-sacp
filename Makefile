# PQ-SACP: common tasks. Run `make help` for the list.

# Uses .venv automatically once scripts/setup.sh has created it.
PY  ?= $(if $(wildcard .venv/bin/python),.venv/bin/python,python3)
RUN ?= $(lastword $(sort $(wildcard results/final-*)))

.PHONY: help setup install liboqs test test-fast lint format smoke quick final resume report paper clean

help:
	@echo "setup      one-time setup: .venv, dependencies, liboqs (no root needed)"
	@echo "install    install the package with report and dev extras"
	@echo "liboqs     build the pinned liboqs into .deps/oqs (HQC, SLH-DSA, FN-DSA suites)"
	@echo "test-fast  tests without the SLH-DSA suites (about 30 seconds)"
	@echo "test       all tests (about 5 minutes)"
	@echo "lint       ruff check;  format: ruff format"
	@echo "smoke      every experiment at tiny sizes (about 3 minutes): checks the setup"
	@echo "quick      every experiment at reduced sizes (about 7 minutes)"
	@echo "final      the run for the paper (30-60 minutes; see RUNNING.md)"
	@echo "resume     continue an interrupted final run: make resume RUN=results/final-..."
	@echo "report     regenerate the report of RUN=$(RUN)"
	@echo "paper      same, with PDF, PNG and SVG figures"

setup:
	bash scripts/setup.sh

install:
	$(PY) -m pip install -e ".[report,dev]"

liboqs:
	PYTHON=$(PY) bash scripts/build_liboqs.sh

test:
	$(PY) -m pytest

test-fast:
	$(PY) -m pytest -m "not slow"

lint:
	$(PY) -m ruff check pqsacp bench tests

format:
	$(PY) -m ruff format pqsacp bench tests

smoke:
	rm -rf results/smoke
	$(PY) -m bench.run --preset smoke --out results/smoke

quick:
	$(PY) -m bench.run --preset quick

final:
	$(PY) -m bench.run --preset final

resume:
	$(PY) -m bench.run --preset final --out $(RUN) --resume

report:
	$(PY) -m bench.report --in $(RUN)

paper:
	$(PY) -m bench.report --in $(RUN) --formats pdf,png,svg

clean:
	rm -rf results/smoke .pytest_cache .ruff_cache *.egg-info
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
