"""Run the API server: ``python -m hawkxdr.api``."""

from typing import Any

import uvicorn

from hawkxdr.core.logging import configure_logging
from hawkxdr.core.settings import ApiSettings


def server_options(settings: ApiSettings) -> dict[str, Any]:
    """Return the keyword arguments for ``uvicorn.run``.

    ``proxy_headers`` is off: uvicorn would otherwise trust ``X-Forwarded-For`` from 127.0.0.1
    and replace the peer address, which the operator API's failed-login limit relies on being
    the real direct peer.
    """
    return {
        # An import string, so that each worker process builds its own application.
        "app": "hawkxdr.api.app:create_app",
        "factory": True,
        "workers": settings.api_workers,
        "host": settings.api_host,
        "port": settings.api_port,
        "log_config": None,
        "access_log": False,
        "server_header": False,
        "proxy_headers": False,
        "timeout_graceful_shutdown": settings.shutdown_timeout_seconds,
    }


def main() -> None:
    """Serve until SIGINT or SIGTERM, then drain requests and close pools."""
    # Read here too, so missing configuration stops the start before any worker does.
    settings = ApiSettings()
    configure_logging(settings.log_level)
    uvicorn.run(**server_options(settings))


if __name__ == "__main__":
    main()
