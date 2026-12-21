"""Run the MCP gateway: ``python -m hawkxdr.mcp_gateway`` or ``hawkxdr-mcp-gateway``."""

import uvicorn

from hawkxdr.core.logging import configure_logging
from hawkxdr.core.settings import McpGatewaySettings


def main() -> None:
    """Serve until SIGINT or SIGTERM, then drain requests and close pools."""
    # Read here too, so missing configuration stops the start before the server does.
    settings = McpGatewaySettings()
    configure_logging(settings.log_level)
    uvicorn.run(
        "hawkxdr.mcp_gateway.server:create_app",
        factory=True,
        host=settings.mcp_gateway_host,
        port=settings.mcp_gateway_port,
        log_config=None,
        access_log=False,
        server_header=False,
        # Off, as in the API: uvicorn would otherwise take the peer address, which refused
        # tokens are counted against, from X-Forwarded-For when the peer is 127.0.0.1.
        proxy_headers=False,
        timeout_graceful_shutdown=20,
    )


if __name__ == "__main__":
    main()
