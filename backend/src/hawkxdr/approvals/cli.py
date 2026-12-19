"""Operator command line: ``hawkxdr-operator``. Talks to the API; never to the database.

There is no ``--actor``: who you are is what your token proves. The token comes from the
environment variable whose NAME is given (default ``HAWKXDR_OPERATOR_TOKEN``), never from an
argument. Output is JSON with non-ASCII escaped, so text from a report or a reason cannot move
the cursor or hide itself in a terminal. That text is untrusted.
"""

import json
import os
from typing import Annotated, Any
from urllib.parse import urlsplit
from uuid import UUID

import httpx
import typer

app = typer.Typer(
    help="HawkXDR operator: review and decide on investigations.",
    no_args_is_help=True,
    pretty_exceptions_show_locals=False,
)
TOKEN_ENV = Annotated[
    str,
    typer.Option("--token-env", help="NAME of the variable that holds your operator token."),
]
Investigation = Annotated[UUID, typer.Argument(help="Investigation ID.")]
_LOCAL = {"localhost", "127.0.0.1", "::1"}


def _client(token_env: str, timeout: float = 15.0) -> httpx.Client:
    base = os.environ.get("HAWKXDR_API_URL", "http://127.0.0.1:8000")
    parts = urlsplit(base)
    if parts.scheme != "https" and not (parts.scheme == "http" and parts.hostname in _LOCAL):
        typer.echo("error: HAWKXDR_API_URL must be https (http only for localhost)", err=True)
        raise typer.Exit(code=2)
    token = os.environ.get(token_env, "")
    if not token:
        typer.echo(f"error: the environment variable {token_env} is not set", err=True)
        raise typer.Exit(code=2)
    # No redirects and no proxies from the environment: the token goes to this address only.
    return httpx.Client(
        base_url=base,
        headers={"Authorization": f"Bearer {token}"},
        follow_redirects=False,
        trust_env=False,
        timeout=timeout,
    )


def _finish(response: httpx.Response) -> dict[str, Any]:
    try:
        body = response.json()
    except ValueError:
        body = {"detail": "unreadable_answer"}
    if response.status_code != 200:
        typer.echo(f"error: {response.status_code} {json.dumps(body)}", err=True)
        raise typer.Exit(code=1)
    return body  # type: ignore[no-any-return]


def _print(body: dict[str, Any]) -> None:
    typer.echo(json.dumps(body, indent=2, ensure_ascii=True))


@app.command()
def pending(token_env: TOKEN_ENV = "HAWKXDR_OPERATOR_TOKEN") -> None:  # noqa: S107
    """List investigations awaiting a decision, with the reason code of each."""
    with _client(token_env) as client:
        _print(_finish(client.get("/v1/operator/approvals/pending")))


@app.command()
def show(investigation_id: Investigation, token_env: TOKEN_ENV = "HAWKXDR_OPERATOR_TOKEN") -> None:  # noqa: S107
    """Show one investigation: its hash, reason code, candidates, report and history."""
    with _client(token_env) as client:
        _print(_finish(client.get(f"/v1/operator/investigations/{investigation_id}")))


@app.command()
def approve(
    investigation_id: Investigation,
    investigation_hash: Annotated[
        str, typer.Option("--investigation-hash", help="The hash `show` printed.")
    ],
    target_id: Annotated[
        UUID | None,
        typer.Option("--target-id", help="One of the candidates, when `show` lists any."),
    ] = None,
    ttl_seconds: Annotated[int | None, typer.Option("--ttl-seconds", min=1)] = None,
    reason: Annotated[str | None, typer.Option("--reason", help="Optional, one line.")] = None,
    token_env: TOKEN_ENV = "HAWKXDR_OPERATOR_TOKEN",  # noqa: S107
) -> None:
    """Approve. Prints the approval token once, on stdout."""
    body: dict[str, Any] = {"investigation_hash": investigation_hash}
    if target_id is not None:
        body["target_id"] = str(target_id)
    if ttl_seconds is not None:
        body["ttl_seconds"] = ttl_seconds
    if reason is not None:
        body["reason"] = reason
    with _client(token_env) as client:
        answer = _finish(
            client.post(f"/v1/operator/investigations/{investigation_id}/approve", json=body)
        )
    _print(answer)
    typer.echo("Hand this approval token to the executor now. It cannot be shown again.", err=True)


@app.command()
def deny(
    investigation_id: Investigation,
    reason: Annotated[str | None, typer.Option("--reason", help="Optional, one line.")] = None,
    token_env: TOKEN_ENV = "HAWKXDR_OPERATOR_TOKEN",  # noqa: S107
) -> None:
    """Deny for good. Revokes an approval that has not been used."""
    body: dict[str, Any] = {} if reason is None else {"reason": reason}
    with _client(token_env) as client:
        _print(
            _finish(client.post(f"/v1/operator/investigations/{investigation_id}/deny", json=body))
        )


@app.command()
def execute(
    approval_id: Annotated[UUID, typer.Argument(help="Approval ID, from `approve`.")],
    approval_token_env: Annotated[
        str,
        typer.Option(
            "--approval-token-env", help="NAME of the variable that holds the approval token."
        ),
    ],
    token_env: TOKEN_ENV = "HAWKXDR_OPERATOR_TOKEN",  # noqa: S107
) -> None:
    """Execute an approval once, then show its verification. Approvers only.

    Run it again to see the first result; it also finishes a verification or alert that a crash
    left undone, and never runs the action a second time.
    """
    if approval_token_env.startswith("hxp_") or not approval_token_env.isidentifier():
        typer.echo(
            "error: --approval-token-env takes the NAME of a variable, not the token itself",
            err=True,
        )
        raise typer.Exit(code=2)
    raw = os.environ.get(approval_token_env, "")
    if not raw:
        typer.echo(f"error: the environment variable {approval_token_env} is not set", err=True)
        raise typer.Exit(code=2)
    # Verification can wait for a cache to expire, so the call may take longer than a read.
    with _client(token_env, timeout=90.0) as client:
        _print(
            _finish(
                client.post(
                    f"/v1/operator/approvals/{approval_id}/execute",
                    json={"approval_token": raw},
                )
            )
        )


@app.command()
def status(
    approval_id: Annotated[UUID, typer.Argument(help="Approval ID.")],
    token_env: TOKEN_ENV = "HAWKXDR_OPERATOR_TOKEN",  # noqa: S107
) -> None:
    """Show an execution, its verification and its alert. Read-only: it changes nothing."""
    with _client(token_env) as client:
        _print(_finish(client.get(f"/v1/operator/approvals/{approval_id}/execution")))
