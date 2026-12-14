"""Admin command line: ``hawkxdr-admin``. Connects as the runtime role."""

import asyncio
from collections.abc import Awaitable, Callable
from datetime import timedelta
from typing import Annotated
from uuid import UUID

import typer
from pydantic import ValidationError

from hawkxdr.core.db.engine import SessionFactory, create_engine, create_session_factory
from hawkxdr.core.logging import configure_logging
from hawkxdr.core.settings import DatabaseSettings
from hawkxdr.tenants import service

app = typer.Typer(
    help="HawkXDR tenant administration.",
    no_args_is_help=True,
    # Tracebacks must not dump local variables, which can hold raw keys.
    pretty_exceptions_show_locals=False,
)

OrgId = Annotated[UUID, typer.Option("--org-id", help="Organization ID.")]
AppId = Annotated[UUID, typer.Option("--app-id", help="Application ID.")]
KeyId = Annotated[UUID, typer.Option("--key-id", help="API key ID.")]


def _run[T](operation: Callable[[SessionFactory], Awaitable[T]]) -> T:
    """Run one operation with its own engine, mapping refusals to exit code 1."""
    try:
        settings = DatabaseSettings()
    except ValidationError as error:
        missing = ", ".join(str(item["loc"][0]).upper() for item in error.errors())
        typer.echo(f"error: missing or invalid environment variables: {missing}", err=True)
        raise typer.Exit(code=2) from None
    configure_logging(settings.log_level)

    async def execute() -> T:
        engine = create_engine(settings)
        try:
            return await operation(create_session_factory(engine))
        finally:
            await engine.dispose()

    try:
        return asyncio.run(execute())
    except service.TenantError as error:
        typer.echo(f"error: {error}", err=True)
        raise typer.Exit(code=1) from None


def _print_key(issued: service.IssuedKey) -> None:
    typer.echo(f"key_id: {issued.key_id}")
    typer.echo(f"api_key: {issued.raw}")
    typer.echo("Store this key now. It cannot be shown again.", err=True)


@app.command()
def create_org(name: Annotated[str, typer.Argument(help="Organization name.")]) -> None:
    """Create an organization."""
    typer.echo(f"org_id: {_run(lambda f: service.create_organization(f, name))}")


@app.command()
def create_app(
    org_id: OrgId, name: Annotated[str, typer.Argument(help="Application name.")]
) -> None:
    """Create an application."""
    typer.echo(f"app_id: {_run(lambda f: service.create_application(f, org_id, name))}")


@app.command()
def issue_api_key(
    org_id: OrgId,
    app_id: AppId,
    name: Annotated[str, typer.Option("--name", help="Label for the key.")],
    scope: Annotated[list[str] | None, typer.Option("--scope", help="Repeatable.")] = None,
    expires_in_days: Annotated[int | None, typer.Option(min=1, help="Default: never.")] = None,
) -> None:
    """Issue an API key and print it once."""
    lifetime = None if expires_in_days is None else timedelta(days=expires_in_days)
    _print_key(
        _run(lambda f: service.issue_api_key(f, org_id, app_id, name, scope or [], lifetime))
    )


@app.command()
def revoke_api_key(org_id: OrgId, key_id: KeyId) -> None:
    """Revoke an API key immediately."""
    _run(lambda f: service.revoke_api_key(f, org_id, key_id))
    typer.echo(f"revoked: {key_id}")


@app.command()
def rotate_api_key(org_id: OrgId, key_id: KeyId) -> None:
    """Issue a replacement key. The old one works until you revoke it."""
    _print_key(_run(lambda f: service.rotate_api_key(f, org_id, key_id)))
    typer.echo(f"The old key is still valid. Revoke it with --key-id {key_id}.", err=True)
