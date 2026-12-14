COMPOSE := docker compose -f deploy/docker-compose.yml
UV := uv run --directory backend --locked

.PHONY: up down migrate test lint typecheck fmt

up:
	$(COMPOSE) up -d --build

down:
	$(COMPOSE) down

migrate:
	$(COMPOSE) run --rm --build migrate

test:
	$(UV) pytest

lint:
	$(UV) ruff check .
	$(UV) ruff format --check .

typecheck:
	$(UV) mypy

fmt:
	$(UV) ruff check --fix .
	$(UV) ruff format .
