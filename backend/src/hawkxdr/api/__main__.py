"""Run the API server: ``python -m hawkxdr.api``."""

import uvicorn

from hawkxdr.core.logging import configure_logging
from hawkxdr.core.settings import ApiSettings


def main() -> None:
    """Serve until SIGINT or SIGTERM, then drain requests and close pools."""
    # Read here too, so missing configuration stops the start before any worker does.
    settings = ApiSettings()
    configure_logging(settings.log_level)
    uvicorn.run(
        # An import string, so that each worker process builds its own application.
        "hawkxdr.api.app:create_app",
        factory=True,
        workers=settings.api_workers,
        host=settings.api_host,
        port=settings.api_port,
        log_config=None,
        access_log=False,
        server_header=False,
        timeout_graceful_shutdown=settings.shutdown_timeout_seconds,
    )


if __name__ == "__main__":
    main()
