"""Command-line entry point."""
import asyncio
import sys

from .config import ConfigError, load_bearer_token_digest, load_config
from .sanitize import log_event


def main() -> None:
    try:
        config = load_config()
        digest = (
            load_bearer_token_digest(config.token_file)
            if config.transport == "streamable-http" and config.token_file is not None
            else None
        )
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
