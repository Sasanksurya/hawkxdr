"""Run the API server: ``python -m hawkxdr.api``."""

import uvicorn

from hawkxdr.api.app import create_app
from hawkxdr.core.settings import ApiSettings


def main() -> None:
    """Serve until SIGINT or SIGTERM, then drain requests and close pools."""
    settings = ApiSettings()
    uvicorn.run(
        create_app(settings),
        host=settings.api_host,
        port=settings.api_port,
        log_config=None,
        access_log=False,
        server_header=False,
        timeout_graceful_shutdown=settings.shutdown_timeout_seconds,
    )


if __name__ == "__main__":
    main()
