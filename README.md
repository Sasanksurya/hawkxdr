# HawkXDR

Open-source, multi-tenant security platform for AI apps and AI agents.
AI investigates, policy blocks, a human approves, the system acts and proves it worked.

Early development: see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and
[docs/PROGRESS.md](docs/PROGRESS.md).

## Requirements

Docker with Compose, [uv](https://docs.astral.sh/uv/), and make. uv installs Python 3.12.

## Run locally

```bash
cp .env.example deploy/.env   # then fill in the three Compose passwords
make up
curl http://127.0.0.1:8000/readyz
```

The database roles and passwords are created when the Postgres volume is first
initialised. To change them later, alter the roles or remove the volume.

`make migrate` applies migrations and creates the next three monthly `events` partitions.

## Manage tenants

```bash
docker compose -f deploy/docker-compose.yml run --rm api hawkxdr-admin --help
```

Commands: `create-org`, `create-app`, `issue-api-key`, `rotate-api-key`, `revoke-api-key`.
A raw API key is printed once and only its hash is stored.

## Develop

```bash
make lint typecheck test   # tests start real Postgres and Redis containers
make fmt
uv run --directory backend pre-commit install
```

## License

[Apache-2.0](LICENSE)
