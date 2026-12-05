# ActionGuard developer commands. `make check` runs everything CI runs.
PY      ?= .venv/bin/python
PORT    ?= 8000
APP     := main:create_app

.PHONY: help install lint typecheck security test check run build-ui assets-check bench e2e demo clean

help:            ## list the targets
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-13s %s\n", $$1, $$2}'

install:         ## Python + Node dev dependencies
	python3 -m venv .venv && $(PY) -m pip install -r requirements-dev.txt
	npm ci

lint:            ## ruff (Python) and eslint (dashboard sources)
	$(PY) -m ruff check actionguard scripts tests docs
	npm run --silent lint:js

typecheck:       ## mypy --strict on the backend
	$(PY) -m mypy

security:        ## bandit (medium+) and pip-audit
	$(PY) -m bandit -q -c pyproject.toml -r actionguard/backend scripts -ll
	$(PY) -m pip_audit -r requirements.txt

test:            ## the full suite (unit, api, contracts, e2e) with coverage (fails under 96%)
	$(PY) -m pytest -q --cov=actionguard/backend --cov-report=term-missing --cov-fail-under=96

check: lint typecheck security assets-check test  ## everything CI runs

run:             ## serve the API and dashboard on http://localhost:$(PORT)/ui
	cd actionguard/backend && ../../$(PY) -m uvicorn --factory $(APP) --port $(PORT)

build-ui:        ## bundle src/ into app.min.js (esbuild), rebuild the Tailwind CSS, stamp hashes into index.html
	npm run build
	$(PY) scripts/stamp_assets.py

assets-check:    ## fail if index.html's asset hashes are stale
	$(PY) scripts/stamp_assets.py --check

bench:           ## 1000 guarded tool calls: p50 / p95 / p99
	$(PY) scripts/bench.py --calls 1000

e2e:             ## real server + real dashboard in jsdom: axe-core and every Attack Lab scenario
	$(PY) -m pytest -q -m e2e

demo:            ## the terminal demo against a running server
	$(PY) scripts/demo_cli.py http://localhost:$(PORT)

clean:
	rm -rf .pytest_cache .mypy_cache .ruff_cache .coverage coverage.xml htmlcov
