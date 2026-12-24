"""Command-line entry point."""
import asyncio
import sys

from .config import ConfigError, load_config, load_optional_bearer_token_digest
from .sanitize import log_event


def main() -> None:
    try:
        config = load_config()
        digest = load_optional_bearer_token_digest(config)
    except ConfigError as exc:
        print(str(exc), file=sys.stderr)
        raise SystemExit(1) from None
    from .server import run_http, run_stdio

    log_event("server_start", transport=config.transport,
              bind_host=config.bind_host, bind_port=config.bind_port)
    if config.transport == "stdio":
        asyncio.run(run_stdio(config))
    else:
        if digest is None and config.static_token is None and not config.oauth_enabled:
            raise SystemExit(1)
        run_http(config, digest)


if __name__ == "__main__":
    main()
