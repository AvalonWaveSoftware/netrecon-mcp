"""MVP OAuth-only startup and fail-closed configuration tests (AC10, AC11)."""

from __future__ import annotations

import sys
import types
from typing import Any

import pytest
from oauth_helpers import (
    AUDIENCE,
    ENTRA_TID,
    ISSUER_ENTRA_V1,
    ISSUER_ENTRA_V2,
    ISSUER_GENERIC,
    PUBLIC_ORIGIN,
    REQUIRED_SCOPE,
    make_oauth_env,
)

from netrecon_mcp import __main__ as cli_main
from netrecon_mcp.config import ConfigError, load_config

_MCP_ENV_VARS = (
    "MCP_TRANSPORT",
    "MCP_BIND_HOST",
    "MCP_BIND_PORT",
    "MCP_TOKEN_FILE",
    "MCP_ALLOWED_HOSTS",
    "MCP_ALLOWED_ORIGINS",
    "MCP_ALLOWED_CIDRS",
    "MCP_WHOIS_SERVER",
    "MCP_OAUTH_ISSUERS",
    "MCP_OAUTH_AUDIENCES",
    "MCP_OAUTH_REQUIRED_SCOPES",
    "MCP_OAUTH_ALLOWED_TENANT_IDS",
    "MCP_OAUTH_ALLOWED_CLIENT_IDS",
    "MCP_PUBLIC_ORIGIN",
    "MCP_TRUSTED_PROXIES",
)


def _clear_mcp_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in _MCP_ENV_VARS:
        monkeypatch.delenv(var, raising=False)


def test_stdio_transport_succeeds_with_no_auth_and_no_oauth_config(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """AC10: MCP_TRANSPORT=stdio works with no auth and no OAuth config."""
    cfg = load_config({"MCP_TRANSPORT": "stdio"})
    assert cfg.transport == "stdio"
    assert cfg.oauth_enabled is False
    assert cfg.oauth_issuers == ()
    assert cfg.oauth_audiences == ()
    assert cfg.oauth_required_scopes == ()
    assert cfg.public_origin is None

    _clear_mcp_env(monkeypatch)
    monkeypatch.setenv("MCP_TRANSPORT", "stdio")

    dispatched: list[Any] = []
    fake_server = types.ModuleType("netrecon_mcp.server")

    async def fake_run_stdio(config: Any) -> None:
        dispatched.append(config)

    fake_server.run_stdio = fake_run_stdio  # type: ignore[attr-defined]
    fake_server.run_http = lambda config: pytest.fail("run_http should not be called for stdio")  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "netrecon_mcp.server", fake_server)

    cli_main.main()
    assert len(dispatched) == 1
    assert dispatched[0].transport == "stdio"
    assert dispatched[0].oauth_enabled is False


@pytest.mark.parametrize(
    "no_oauth_env",
    [
        {},
        {"MCP_TRANSPORT": "streamable-http"},
    ],
)
def test_streamable_http_without_oauth_config_fails_closed_at_startup(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    no_oauth_env: dict[str, str],
) -> None:
    """AC10: load_config succeeds without OAuth, while HTTP startup fails closed."""
    cfg = load_config(no_oauth_env)
    assert cfg.transport == "streamable-http"
    assert cfg.oauth_enabled is False

    _clear_mcp_env(monkeypatch)
    for key, value in no_oauth_env.items():
        monkeypatch.setenv(key, value)

    with pytest.raises(SystemExit) as exit_info:
        cli_main.main()
    assert exit_info.value.code != 0
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.strip() != ""
    assert "oauth" in captured.err.lower()


@pytest.mark.parametrize(
    "partial_env",
    [
        {
            "MCP_TRANSPORT": "streamable-http",
            "MCP_OAUTH_ISSUERS": ISSUER_GENERIC,
            "MCP_OAUTH_AUDIENCES": AUDIENCE,
            "MCP_OAUTH_REQUIRED_SCOPES": REQUIRED_SCOPE,
        },
        {
            "MCP_TRANSPORT": "streamable-http",
            "MCP_OAUTH_ISSUERS": ISSUER_GENERIC,
            "MCP_OAUTH_AUDIENCES": AUDIENCE,
            "MCP_PUBLIC_ORIGIN": PUBLIC_ORIGIN,
        },
        {
            "MCP_TRANSPORT": "streamable-http",
            "MCP_OAUTH_ISSUERS": ISSUER_GENERIC,
            "MCP_OAUTH_REQUIRED_SCOPES": REQUIRED_SCOPE,
            "MCP_PUBLIC_ORIGIN": PUBLIC_ORIGIN,
        },
        {
            "MCP_TRANSPORT": "streamable-http",
            "MCP_OAUTH_AUDIENCES": AUDIENCE,
            "MCP_OAUTH_REQUIRED_SCOPES": REQUIRED_SCOPE,
            "MCP_PUBLIC_ORIGIN": PUBLIC_ORIGIN,
        },
        {
            "MCP_TRANSPORT": "streamable-http",
            "MCP_OAUTH_ISSUERS": ISSUER_ENTRA_V2,
            "MCP_OAUTH_AUDIENCES": AUDIENCE,
            "MCP_OAUTH_REQUIRED_SCOPES": REQUIRED_SCOPE,
            "MCP_PUBLIC_ORIGIN": PUBLIC_ORIGIN,
        },
    ],
)
def test_streamable_http_with_partial_oauth_config_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    partial_env: dict[str, str],
) -> None:
    """AC10: Partial OAuth config raises ConfigError and causes HTTP startup to exit nonzero."""
    with pytest.raises(ConfigError) as exc_info:
        load_config(partial_env)
    assert "oauth" in str(exc_info.value).lower()

    _clear_mcp_env(monkeypatch)
    for key, value in partial_env.items():
        monkeypatch.setenv(key, value)

    with pytest.raises(SystemExit) as exit_info:
        cli_main.main()
    assert exit_info.value.code != 0
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.strip() != ""
    assert "oauth" in captured.err.lower()


@pytest.mark.parametrize(
    "env_value",
    [
        "/run/secrets/netrecon_mcp_bearer_token",
        "/tmp/tok",
        "",
    ],
)
@pytest.mark.parametrize("mode", ["http_no_oauth", "http_with_oauth", "stdio"])
def test_unsupported_token_env_always_rejected_explicitly(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    env_value: str,
    mode: str,
) -> None:
    """AC11: MCP_TOKEN_FILE set to any value (including empty string) fails closed naming MCP_TOKEN_FILE."""
    if mode == "http_no_oauth":
        env = {"MCP_TRANSPORT": "streamable-http", "MCP_TOKEN_FILE": env_value}
    elif mode == "http_with_oauth":
        env = {
            **make_oauth_env(),
            "MCP_TRANSPORT": "streamable-http",
            "MCP_TOKEN_FILE": env_value,
        }
    else:
        env = {"MCP_TRANSPORT": "stdio", "MCP_TOKEN_FILE": env_value}

    with pytest.raises(ConfigError) as exc_info:
        load_config(env)
    assert "MCP_TOKEN_FILE" in str(exc_info.value)

    _clear_mcp_env(monkeypatch)
    for key, value in env.items():
        monkeypatch.setenv(key, value)

    with pytest.raises(SystemExit) as exit_info:
        cli_main.main()
    assert exit_info.value.code != 0
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "MCP_TOKEN_FILE" in captured.err


@pytest.mark.parametrize(
    ("issuers", "tenants"),
    [
        (ISSUER_GENERIC, ""),
        (ISSUER_ENTRA_V1, ENTRA_TID),
        (ISSUER_ENTRA_V2, ENTRA_TID),
        (f"{ISSUER_ENTRA_V1},{ISSUER_ENTRA_V2}", ENTRA_TID),
    ],
)
def test_streamable_http_with_complete_oauth_config_succeeds(
    monkeypatch: pytest.MonkeyPatch,
    issuers: str,
    tenants: str,
) -> None:
    """AC10: Complete OAuth config for streamable-http succeeds in load_config and __main__.main()."""
    env = {
        **make_oauth_env(issuers=issuers, tenants=tenants),
        "MCP_TRANSPORT": "streamable-http",
    }
    cfg = load_config(env)
    assert cfg.transport == "streamable-http"
    assert cfg.oauth_enabled is True
    assert cfg.public_origin == PUBLIC_ORIGIN

    _clear_mcp_env(monkeypatch)
    for key, value in env.items():
        monkeypatch.setenv(key, value)

    dispatched: list[Any] = []
    fake_server = types.ModuleType("netrecon_mcp.server")
    fake_server.run_http = lambda config: dispatched.append(config)  # type: ignore[attr-defined]
    fake_server.run_stdio = lambda config: pytest.fail("run_stdio should not be called for HTTP")  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "netrecon_mcp.server", fake_server)

    cli_main.main()
    assert len(dispatched) == 1
    assert dispatched[0].transport == "streamable-http"
    assert dispatched[0].oauth_enabled is True
