# Targets are the project's actual workflow. `make check` is what CI
# runs and what every commit must leave passing.

.PHONY: help setup db migrate seed reset roles test lint evals holdout gate demo agent api worker specialists clean check config

help:
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) \
	 | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-14s %s\n", $$1, $$2}'

setup:          ## install dependencies
	pip install -r requirements.txt

db:             ## start a local postgres (sandbox fallback; prefer docker compose)
	./scripts/devdb.sh

migrate:        ## apply pending migrations
	python -m warehouse.migrate

seed:           ## load 120 pipelines and 90 days of healthy history
	python -m warehouse.seed

reset:          ## drop everything and rebuild from scratch
	python -m warehouse.migrate --reset && python -m warehouse.seed

roles:          ## create the component database logins from PGUSER_<ROLE>/PGPASSWORD_<ROLE>
	python -m warehouse.roles --provision

config:         ## list what APP_ENV=production would refuse
	python -m warehouse.settings --check

test:           ## run the test suite
	python -m pytest tests/ -q

lint:           ## ruff
	ruff check .

evals:          ## both splits, with the generalisation gap
	python -m evals.run

holdout:        ## the held-out split only -- the number worth quoting
	python -m evals.run --split held_out

tlc:            ## the real-world split, derived from published NYC TLC data
	python -m evals.run --split tlc

gate:           ## evals with CI thresholds enforced
	python -m evals.run --repeats 3 --gate

demo:           ## walk one incident end to end without an LLM
	python -m ops.demo upstream_cascade

console:        ## live operator console -- watch a run, then approve or reject
	python -m ops.live --scenario upstream_cascade --demo-identities

api:            ## serve the HTTP API on http://127.0.0.1:8000/docs
	python -m api.serve

worker:         ## run the jobs the API queues
	python -m api.worker

agent:          ## run the agent against one scenario
	python -m agent.run --scenario upstream_cascade

specialists:    ## run the A2A specialist services
	python -m a2a.run_specialists

check: lint test gate   ## everything CI runs

clean:
	rm -rf eval_results .pytest_cache .ruff_cache
