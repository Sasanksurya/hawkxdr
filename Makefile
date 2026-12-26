COMPOSE := docker compose -f deploy/docker-compose.yml
UV := uv run --directory backend --locked
# One ruff configuration for the backend, SDK and examples.
RUFF_PATHS := --config pyproject.toml . ../sdk ../examples ../deploy ../evals ../simulator
# The OPA that Compose runs, so nothing needs installing.
OPA := docker run --rm -v "$(CURDIR)/policies:/policies:ro" openpolicyagent/opa:1.23.2

.PHONY: up down observability-up observability-down roles migrate gate redteam redteam-cleanup bench-guard bench-compare bench-restore test lint typecheck fmt policy eval \
	eval-investigator eval-investigator-cost eval-investigator-live console-check \
	security security-secrets security-sast security-deps

up:
	$(COMPOSE) up -d --build

# The profile is named so that `down` also removes Prometheus and Grafana if they run.
down:
	$(COMPOSE) --profile observability down

# Prometheus and Grafana only (docs/OBSERVABILITY.md). `make up` first; it never starts them.
observability-up:
	$(COMPOSE) --profile observability up -d --wait prometheus grafana || \
		{ $(COMPOSE) --profile observability logs --tail=20 grafana; exit 1; }

# Removes the two containers. The collected metrics stay in their volume.
observability-down:
	$(COMPOSE) --profile observability rm --stop --force --volumes grafana prometheus

# Creates any missing database role on an existing Postgres volume.
roles:
	$(COMPOSE) up -d --wait postgres
	$(COMPOSE) exec postgres sh /docker-entrypoint-initdb.d/init-roles.sh

migrate:
	$(COMPOSE) run --rm --build migrate

# Stage gate against the running stack (`make up` first).
gate:
	PYTHONPATH=$(CURDIR)/sdk/src:$(CURDIR)/simulator/src $(UV) python ../deploy/gate.py

# Attacks a Compose project of its own, never the running stack, and removes it with its volumes.
# Rewrites simulator/results/. Takes several minutes; not part of CI. REDTEAM_ARGS takes the
# command's options, such as --only CRED-07.
redteam:
	PYTHONPATH=$(CURDIR)/sdk/src:$(CURDIR)/simulator/src $(UV) python -m hawkxdr_sim run $(REDTEAM_ARGS)

redteam-cleanup:
	PYTHONPATH=$(CURDIR)/sdk/src:$(CURDIR)/simulator/src $(UV) python -m hawkxdr_sim cleanup

# Guard latency against the running stack (`make up` first); rewrites the numbers in
# docs/EVALS.md. BENCH_ARGS takes the script's options, such as --no-write.
bench-guard:
	PYTHONPATH=$(CURDIR)/sdk/src $(UV) python ../deploy/bench_guard.py $(BENCH_ARGS)

# Compares the guard with metrics off, on, and on with the observability profile up. It recreates
# the running stack's services many times and restores them at the end; 18 runs take about 80
# minutes, and starting it again carries on. BENCH_PHASE is trial, baseline or compare.
BENCH_PHASE ?= compare
bench-compare:
	PYTHONPATH=$(CURDIR)/sdk/src $(UV) python ../deploy/bench_compare.py run $(BENCH_PHASE)

# Puts the stack back if bench-compare was killed.
bench-restore:
	PYTHONPATH=$(CURDIR)/sdk/src $(UV) python ../deploy/bench_compare.py restore

test:
	$(UV) pytest

# The console: the same five steps as the CI job. Needs Node 22.
console-check:
	cd console && npm ci --ignore-scripts --no-audit
	cd console && npm run typecheck
	cd console && npm run lint
	cd console && npm test
	cd console && npm run build
	cd console && npm audit --omit=dev --audit-level=low
	cd console && npm audit --audit-level=high

# The scanners of CI's security jobs, at the same pinned versions, over what git holds (tracked and
# staged files, and the history). Needs Docker and Python 3.12; reports go to .security/reports.
# See docs/SECURITY_SCANNING.md.
security:
	security/scan.sh all

security-secrets:
	security/scan.sh secrets

security-sast:
	security/scan.sh sast

security-deps:
	security/scan.sh deps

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

# Investigator evals (stage 5c). All numbers are on the project's own synthetic golden set.
# The fake-provider run needs Docker (a throw-away Postgres) and no key; it checks the harness.
eval-investigator:
	PYTHONPATH=$(CURDIR) $(UV) python -m evals.investigator validate
	PYTHONPATH=$(CURDIR) $(UV) python -m evals.investigator run --provider fake --out ../evals/investigator/results/fake.json
	PYTHONPATH=$(CURDIR) $(UV) python -m evals.investigator compare ../evals/investigator/results/fake.json

# How many model calls and roughly how many tokens a live run would use. No key, no database.
eval-investigator-cost:
	PYTHONPATH=$(CURDIR) $(UV) python -m evals.investigator run --dry-run --provider groq $(EVAL_ARGS)

# The LIVE eval against Groq: your own free key, read from GROQ_API_KEY (the environment, else
# the line GROQ_API_KEY=... in .env). Never part of `make gate` or CI. EVAL_ARGS adds options,
# for example EVAL_ARGS="--judge --judge-model llama-3.1-8b-instant".
eval-investigator-live:
	@KEY="$${GROQ_API_KEY:-$$(grep -E '^GROQ_API_KEY=' .env 2>/dev/null | head -1 | cut -d= -f2-)}"; \
	test -n "$$KEY" || { echo "GROQ_API_KEY is not set (environment or .env)"; exit 2; }; \
	GROQ_API_KEY="$$KEY" PYTHONPATH=$(CURDIR) $(UV) python -m evals.investigator run --provider groq $(EVAL_ARGS)
