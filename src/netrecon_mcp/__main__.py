"""Command-line entry point."""
import asyncio
import sys

from .config import ConfigError, load_bearer_token_digest, load_config


def main() -> None:
    try:
        config = load_config()
        digest = load_bearer_token_digest(config.token_file) if config.transport == "streamable-http" else None
    except ConfigError as exc:
        print(str(exc), file=sys.stderr)
        raise SystemExit(1) from None
    from .server import run_http, run_stdio

    if config.transport == "stdio":
        asyncio.run(run_stdio(config))
    else:
        assert digest is not None
        run_http(config, digest)


if __name__ == "__main__":
    main()
