"""Command-line entry point."""
import asyncio
import sys

from .config import ConfigError, load_config
from .sanitize import log_event


def main() -> None:
    try:
        config = load_config()
    except ConfigError as exc:
        print(str(exc), file=sys.stderr)
        raise SystemExit(1) from None
    from .server import run_http, run_stdio

    log_event(
        "server_start",
        transport=config.transport,
        bind_host=config.bind_host,
        bind_port=config.bind_port,
    )
    if config.transport == "stdio":
        asyncio.run(run_stdio(config))
    else:
        if not config.oauth_enabled:
            print("HTTP transport requires OAuth 2.0 configuration", file=sys.stderr)
            raise SystemExit(1)
        try:
            run_http(config)
        except ConfigError as exc:
            print(str(exc), file=sys.stderr)
            raise SystemExit(1) from None


if __name__ == "__main__":
    main()
