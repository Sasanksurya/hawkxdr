COMPOSE := docker compose -f deploy/docker-compose.yml
UV := uv run --directory backend --locked
# One ruff configuration for the backend, SDK and examples.
RUFF_PATHS := --config pyproject.toml . ../sdk ../examples ../deploy
# The OPA that Compose runs, so nothing needs installing.
OPA := docker run --rm -v "$(CURDIR)/policies:/policies:ro" openpolicyagent/opa:1.23.2

.PHONY: up down roles migrate gate bench-guard test lint typecheck fmt policy eval

up:
	$(COMPOSE) up -d --build

down:
	$(COMPOSE) down

# Creates any missing database role on an existing Postgres volume.
roles:
	$(COMPOSE) up -d --wait postgres
	$(COMPOSE) exec postgres sh /docker-entrypoint-initdb.d/init-roles.sh

migrate:
	$(COMPOSE) run --rm --build migrate

# Stage gate against the running stack (`make up` first).
gate:
	PYTHONPATH=$(CURDIR)/sdk/src $(UV) python ../deploy/gate.py

# Guard latency against the running stack (`make up` first); rewrites the numbers in
# docs/EVALS.md. BENCH_ARGS takes the script's options, such as --no-write.
bench-guard:
	PYTHONPATH=$(CURDIR)/sdk/src $(UV) python ../deploy/bench_guard.py $(BENCH_ARGS)

test:
	$(UV) pytest

policy:
	$(OPA) fmt --diff --fail /policies
	$(OPA) check --strict /policies
	$(OPA) test /policies

# Runs the guard rules and the evidence masker over their synthetic corpora and rewrites
# the numbers in docs/EVALS.md.
eval:
	HAWKXDR_WRITE_EVALS=1 $(UV) pytest tests/test_guard_rules.py tests/test_masking.py -q -s

lint:
	$(UV) ruff check $(RUFF_PATHS)
	$(UV) ruff format --check $(RUFF_PATHS)

typecheck:
	$(UV) mypy

fmt:
	$(UV) ruff check --fix $(RUFF_PATHS)
	$(UV) ruff format $(RUFF_PATHS)
