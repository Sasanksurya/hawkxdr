COMPOSE := docker compose -f deploy/docker-compose.yml
UV := uv run --directory backend --locked
# One ruff configuration for the backend, SDK and examples.
RUFF_PATHS := --config pyproject.toml . ../sdk ../examples ../deploy

.PHONY: up down roles migrate gate test lint typecheck fmt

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

test:
	$(UV) pytest

lint:
	$(UV) ruff check $(RUFF_PATHS)
	$(UV) ruff format --check $(RUFF_PATHS)

typecheck:
	$(UV) mypy

fmt:
	$(UV) ruff check --fix $(RUFF_PATHS)
	$(UV) ruff format $(RUFF_PATHS)
