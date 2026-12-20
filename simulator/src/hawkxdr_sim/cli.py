"""``hawkxdr-sim``: run the red team, the smoke subset or clean up."""

import asyncio
import signal
from collections.abc import Coroutine
from typing import Annotated, Any

import typer

from hawkxdr_sim import project, runner, safety
from hawkxdr_sim.catalog import SPECS
from hawkxdr_sim.stack import (
    ROOT,
    Capability,
    CommandFailed,
    Compose,
    Stack,
    compose_admin,
    require_local_daemon,
)

DEFAULT_SEED = 1337
app = typer.Typer(add_completion=False, no_args_is_help=True, pretty_exceptions_enable=False)

Seed = Annotated[int, typer.Option(help="Same seed, same attacks.")]
ApiUrl = Annotated[str, typer.Option("--api-url", envvar="HAWKXDR_URL")]
GatewayUrl = Annotated[str, typer.Option("--gateway-url", envvar="HAWKXDR_GATEWAY_URL")]
NonLoopback = Annotated[
    bool,
    typer.Option(
        "--allow-non-loopback",
        help="Attack addresses that are not this machine's loopback. Only a stack you own.",
    ),
]


def _run[T](work: Coroutine[Any, Any, T]) -> T:
    """Run ``work``; SIGTERM cancels it like Ctrl-C, so that cleanup still happens."""

    async def guarded() -> T:
        task = asyncio.current_task()
        assert task is not None  # noqa: S101 - inside a task
        asyncio.get_running_loop().add_signal_handler(signal.SIGTERM, task.cancel)
        return await work

    try:
        return asyncio.run(guarded())
    except (safety.Refused, CommandFailed) as error:
        typer.echo(f"error: {error}", err=True)
        raise typer.Exit(code=2) from None


async def _existing_stack(api_url: str, gateway_url: str, allow_non_loopback: bool) -> Stack:
    """Return the default Compose stack, which can be looked at and run inside but not changed."""
    for url in (api_url, gateway_url):
        safety.require_loopback(url, allow_non_loopback=allow_non_loopback)
    await require_local_daemon()
    compose = Compose()
    return Stack(
        api_url=api_url,
        gateway_url=gateway_url,
        admin=compose_admin(compose),
        compose=compose,
        capabilities=frozenset({Capability.PIPELINE}),
    ).verified(allow_non_loopback=allow_non_loopback)


@app.command("list")
def list_scenarios() -> None:
    """List every scenario and what was expected of it."""
    for spec in SPECS:
        typer.echo(f"{spec.id:8} {spec.expected:8} {spec.threat}")


@app.command()
def run(
    seed: Seed = DEFAULT_SEED,
    only: Annotated[
        list[str] | None,
        typer.Option("--only", help="Only this scenario; repeatable. Writes no scoreboard."),
    ] = None,
) -> None:
    """Full run against a throwaway Compose project, which is removed afterwards."""
    done = _run(runner.full(seed, tuple(only or ())))
    errors = [r.spec.id for r in done.results if r.error]
    typer.echo(f"scenarios: {len(done.results)}")
    typer.echo(
        f"different from expected: {', '.join(r.spec.id for r in done.unexpected) or 'none'}"
    )
    typer.echo(f"errors: {', '.join(errors) or 'none'}")
    if not only:
        typer.echo(f"scoreboard: {runner.RESULTS.relative_to(ROOT)}/scoreboard.md")
    if done.unexpected or (done.benign is not None and done.benign.error):
        raise typer.Exit(code=1)


@app.command()
def smoke(
    api_url: ApiUrl = "http://127.0.0.1:8000",
    gateway_url: GatewayUrl = "http://127.0.0.1:8100",
    seed: Seed = DEFAULT_SEED,
    allow_non_loopback: NonLoopback = False,
) -> None:
    """Quick subset against the running default stack. Its organizations stay behind."""

    async def work() -> runner.Run:
        stack = await _existing_stack(api_url, gateway_url, allow_non_loopback)
        return await runner.smoke(stack, seed)

    done = _run(work())
    typer.echo(f"smoke: {len(done.results) - len(done.unexpected)}/{len(done.results)} as expected")
    if done.unexpected or not done.results:
        raise typer.Exit(code=1)


@app.command()
def canary(
    api_url: ApiUrl = "http://127.0.0.1:8000",
    gateway_url: GatewayUrl = "http://127.0.0.1:8100",
    seed: Seed = DEFAULT_SEED,
    allow_non_loopback: NonLoopback = False,
) -> None:
    """Show that a switched-off control is reported as a MISS."""

    async def work() -> None:
        stack = await _existing_stack(api_url, gateway_url, allow_non_loopback)
        await runner.canary(stack, seed)

    _run(work())
    typer.echo("canary: MISS reported with the guard kill switch on")


@app.command()
def cleanup() -> None:
    """Remove what an interrupted full run left behind: the throwaway project and its volumes."""
    _run(project.remove())
    typer.echo(f"removed: {project.DEFAULT_NAME}")


def main() -> None:
    """Run the command line."""
    app()
