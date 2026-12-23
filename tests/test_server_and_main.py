"""CLI entrypoint (__main__) and MCP server / uvicorn wiring tests (NR-M9)."""

from __future__ import annotations

import asyncio
import hashlib
import importlib
import importlib.util
import json
import os
import secrets
import sys
import types
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from netrecon_mcp import __main__ as cli_main
from netrecon_mcp.config import load_config
from netrecon_mcp.http_security import HttpSecurityMiddleware
from netrecon_mcp.schemas import TOOL_INPUT_SCHEMAS, TOOL_NAMES, TOOL_OUTPUT_SCHEMA

_MCP_ENV_VARS = (
    "MCP_TRANSPORT",
    "MCP_BIND_HOST",
    "MCP_BIND_PORT",
    "MCP_TOKEN_FILE",
    "MCP_ALLOWED_HOSTS",
    "MCP_ALLOWED_ORIGINS",
    "MCP_ALLOWED_CIDRS",
    "MCP_WHOIS_SERVER",
)


def _clear_mcp_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in _MCP_ENV_VARS:
        monkeypatch.delenv(var, raising=False)


def _install_fake_mcp(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """Install lightweight stub mcp.* modules into sys.modules and return a capture dict."""
    captured: dict[str, Any] = {}

    @dataclass
    class FakeTool:
        name: str
        description: str
        inputSchema: dict[str, Any]
        outputSchema: dict[str, Any] | None = None

    @dataclass
    class FakeTextContent:
        type: str
        text: str

    @dataclass
    class FakeCallToolResult:
        content: list[Any]
        structuredContent: dict[str, Any] | None = None
        isError: bool = False

    class FakeServer:
        def __init__(self, name: str) -> None:
            self.name = name
            self.list_tools_handler: Any = None
            self.call_tool_handler: Any = None
            captured["server"] = self

        def list_tools(self) -> Any:
            def decorator(fn: Any) -> Any:
                self.list_tools_handler = fn
                return fn

            return decorator

        def call_tool(self, *, validate_input: bool = True) -> Any:
            self.validate_input = validate_input

            def decorator(fn: Any) -> Any:
                self.call_tool_handler = fn
                return fn

            return decorator

        def create_initialization_options(self) -> dict[str, Any]:
            return {}

        async def run(self, read: Any, write: Any, options: Any) -> None:
            captured["stdio_ran"] = True

    @dataclass
    class FakeTransportSecuritySettings:
        enable_dns_rebinding_protection: bool = True
        allowed_hosts: list[str] | None = None
        allowed_origins: list[str] | None = None

    class FakeStreamableHTTPSessionManager:
        def __init__(
            self,
            *,
            app: Any,
            json_response: bool = False,
            stateless: bool = False,
            security_settings: Any = None,
        ) -> None:
            self.app = app
            self.json_response = json_response
            self.stateless = stateless
            self.security_settings = security_settings
            self.run_entered = False
            self.run_exited = False
            captured["session_manager"] = self

        @asynccontextmanager
        async def run(self) -> Any:
            self.run_entered = True
            try:
                yield
            finally:
                self.run_exited = True

        async def handle_request(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
            body = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"ok": True}}).encode("utf-8")
            await send(
                {
                    "type": "http.response.start",
                    "status": 200,
                    "headers": [(b"content-type", b"application/json")],
                }
            )
            await send({"type": "http.response.body", "body": body})

    @asynccontextmanager
    async def fake_stdio_server() -> Any:
        yield (None, None)

    mcp_mod = types.ModuleType("mcp")
    mcp_server_mod = types.ModuleType("mcp.server")
    mcp_lowlevel_mod = types.ModuleType("mcp.server.lowlevel")
    mcp_stdio_mod = types.ModuleType("mcp.server.stdio")
    mcp_http_mgr_mod = types.ModuleType("mcp.server.streamable_http_manager")
    mcp_security_mod = types.ModuleType("mcp.server.transport_security")
    mcp_types_mod = types.ModuleType("mcp.types")

    mcp_lowlevel_mod.Server = FakeServer  # type: ignore[attr-defined]
    mcp_stdio_mod.stdio_server = fake_stdio_server  # type: ignore[attr-defined]
    mcp_http_mgr_mod.StreamableHTTPSessionManager = FakeStreamableHTTPSessionManager  # type: ignore[attr-defined]
    mcp_security_mod.TransportSecuritySettings = FakeTransportSecuritySettings  # type: ignore[attr-defined]
    mcp_types_mod.Tool = FakeTool  # type: ignore[attr-defined]
    mcp_types_mod.TextContent = FakeTextContent  # type: ignore[attr-defined]
    mcp_types_mod.CallToolResult = FakeCallToolResult  # type: ignore[attr-defined]

    for name, mod in (
        ("mcp", mcp_mod),
        ("mcp.server", mcp_server_mod),
        ("mcp.server.lowlevel", mcp_lowlevel_mod),
        ("mcp.server.stdio", mcp_stdio_mod),
        ("mcp.server.streamable_http_manager", mcp_http_mgr_mod),
        ("mcp.server.transport_security", mcp_security_mod),
        ("mcp.types", mcp_types_mod),
    ):
        monkeypatch.setitem(sys.modules, name, mod)

    return captured


def _install_fake_uvicorn(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """Install a lightweight stub uvicorn module and return a capture dict."""
    captured: dict[str, Any] = {"ran": False}

    class FakeConfig:
        def __init__(self, app: Any, **kwargs: Any) -> None:
            self.app = app
            self.kwargs = kwargs
            captured["app"] = app
            captured["config_kwargs"] = kwargs

    class FakeUvicornServer:
        def __init__(self, config: Any) -> None:
            self.config = config
            captured["uvicorn_config"] = config

        def run(self) -> None:
            captured["ran"] = True

    uvicorn_mod = types.ModuleType("uvicorn")
    uvicorn_mod.Config = FakeConfig  # type: ignore[attr-defined]
    uvicorn_mod.Server = FakeUvicornServer  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "uvicorn", uvicorn_mod)
    return captured


def _load_server_module(
    monkeypatch: pytest.MonkeyPatch, *, force_stub_mcp: bool = False
) -> tuple[Any, dict[str, Any], dict[str, Any]]:
    """Import netrecon_mcp.server with real or stubbed mcp/uvicorn as needed."""
    mcp_captured: dict[str, Any] = {}
    if force_stub_mcp or importlib.util.find_spec("mcp") is None:
        mcp_captured = _install_fake_mcp(monkeypatch)

    uvicorn_captured = _install_fake_uvicorn(monkeypatch)
    monkeypatch.delitem(sys.modules, "netrecon_mcp.server", raising=False)
    server_mod = importlib.import_module("netrecon_mcp.server")
    return server_mod, mcp_captured, uvicorn_captured


@pytest.mark.parametrize(
    "bad_env",
    [
        {"MCP_TRANSPORT": "invalid"},
        {"MCP_BIND_PORT": "99999"},
        {"MCP_BIND_HOST": "localhost"},
        {"MCP_ALLOWED_HOSTS": "*"},
    ],
)
def test_main_exits_nonzero_on_invalid_config(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    bad_env: dict[str, str],
) -> None:
    """NR-M9: __main__.main() fails closed with non-zero SystemExit on invalid config."""
    _clear_mcp_env(monkeypatch)
    for k, v in bad_env.items():
        monkeypatch.setenv(k, v)

    with pytest.raises(SystemExit) as exc_info:
        cli_main.main()
    assert exc_info.value.code != 0
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.strip() != ""


def test_main_exits_nonzero_when_http_token_file_missing(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """NR-M9: __main__.main() fails closed when HTTP token file does not exist."""
    _clear_mcp_env(monkeypatch)
    monkeypatch.setenv("MCP_TRANSPORT", "streamable-http")
    monkeypatch.setenv("MCP_TOKEN_FILE", str(tmp_path / "missing_token"))

    with pytest.raises(SystemExit) as exc_info:
        cli_main.main()
    assert exc_info.value.code != 0
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.strip() != ""


@pytest.mark.parametrize(
    "weak_token",
    [
        secrets.token_urlsafe(20),  # too short (< 43 chars)
        "A" * 43,  # low diversity (NR-L3)
        "ab" * 22,  # low diversity (NR-L3)
    ],
)
def test_main_exits_nonzero_on_weak_http_token(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    weak_token: str,
) -> None:
    """NR-M9: __main__.main() fails closed on short or low-diversity HTTP tokens without leaking them."""
    _clear_mcp_env(monkeypatch)
    tok_path = tmp_path / "weak_token"
    tok_path.write_text(weak_token, encoding="ascii")
    os.chmod(tok_path, 0o600)

    monkeypatch.setenv("MCP_TRANSPORT", "streamable-http")
    monkeypatch.setenv("MCP_TOKEN_FILE", str(tok_path))

    with pytest.raises(SystemExit) as exc_info:
        cli_main.main()
    assert exc_info.value.code != 0
    captured = capsys.readouterr()
    assert captured.out == ""
    assert weak_token[:16] not in captured.err


def test_main_exits_nonzero_on_group_readable_http_token(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    ephemeral_token: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """NR-M9 / NR-M5: __main__.main() fails closed when token file has group-readable mode 0o640."""
    _clear_mcp_env(monkeypatch)
    tok_path = tmp_path / "group_readable_token"
    tok_path.write_text(ephemeral_token, encoding="ascii")
    os.chmod(tok_path, 0o640)

    monkeypatch.setenv("MCP_TRANSPORT", "streamable-http")
    monkeypatch.setenv("MCP_TOKEN_FILE", str(tok_path))

    with pytest.raises(SystemExit) as exc_info:
        cli_main.main()
    assert exc_info.value.code != 0
    captured = capsys.readouterr()
    assert captured.out == ""
    assert ephemeral_token[:16] not in captured.err


def test_main_dispatches_streamable_http_and_stdio(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    ephemeral_token: str,
) -> None:
    """NR-M9: __main__.main() dispatches valid streamable-http and stdio configurations."""
    calls: list[tuple[str, Any]] = []

    fake_server_mod = types.ModuleType("netrecon_mcp.server")

    def fake_run_http(config: Any, digest: bytes) -> None:
        calls.append(("http", (config, digest)))

    async def fake_run_stdio(config: Any) -> None:
        calls.append(("stdio", config))

    fake_server_mod.run_http = fake_run_http  # type: ignore[attr-defined]
    fake_server_mod.run_stdio = fake_run_stdio  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "netrecon_mcp.server", fake_server_mod)

    _clear_mcp_env(monkeypatch)
    tok_path = tmp_path / "valid_token"
    tok_path.write_text(ephemeral_token, encoding="ascii")
    os.chmod(tok_path, 0o600)

    monkeypatch.setenv("MCP_TRANSPORT", "streamable-http")
    monkeypatch.setenv("MCP_TOKEN_FILE", str(tok_path))
    cli_main.main()

    assert len(calls) == 1
    assert calls[0][0] == "http"
    cfg_http, digest = calls[0][1]
    assert cfg_http.transport == "streamable-http"
    assert digest == hashlib.sha256(ephemeral_token.encode("ascii")).digest()

    monkeypatch.setenv("MCP_TRANSPORT", "stdio")
    cli_main.main()
    assert len(calls) == 2
    assert calls[1][0] == "stdio"
    assert calls[1][1].transport == "stdio"


def test_create_server_registers_all_tools_and_enforces_execution(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """NR-M9: server.create_server registers all 5 tools with strict schemas and executes cleanly."""
    # Works against real mcp when installed, or stubbed mcp on hosts without mcp.
    server_mod, _, _ = _load_server_module(monkeypatch, force_stub_mcp=False)
    cfg = load_config({})
    srv = server_mod.create_server(cfg)
    assert srv.name == "netrecon-mcp"

    # Also verify handler registration directly using stubbed mcp so both host and container exercise it.
    stub_mod, mcp_cap, _ = _load_server_module(monkeypatch, force_stub_mcp=True)
    stub_srv = stub_mod.create_server(cfg)
    assert stub_srv.name == "netrecon-mcp"
    assert mcp_cap["server"] is stub_srv
    assert stub_srv.validate_input is False

    tools = asyncio.run(stub_srv.list_tools_handler())
    assert tuple(t.name for t in tools) == TOOL_NAMES
    for tool in tools:
        assert tool.inputSchema == TOOL_INPUT_SCHEMAS[tool.name]
        assert tool.outputSchema == TOOL_OUTPUT_SCHEMA

    denied_res = asyncio.run(stub_srv.call_tool_handler("ping", {"target": "127.0.0.1"}))
    assert denied_res.isError is True
    assert denied_res.structuredContent is not None
    assert denied_res.structuredContent["ok"] is False
    assert denied_res.structuredContent["untrusted_output"] is True
    assert denied_res.structuredContent["error"]["code"] == "TARGET_DENIED"
    assert json.loads(denied_res.content[0].text) == denied_res.structuredContent


def test_create_http_app_wraps_middleware_and_handles_lifespan(
    monkeypatch: pytest.MonkeyPatch,
    ephemeral_token: str,
) -> None:
    """NR-M9: server.create_http_app wires HttpSecurityMiddleware, security settings, and lifespan."""
    server_mod, mcp_cap, _ = _load_server_module(monkeypatch, force_stub_mcp=False)
    cfg = load_config(
        {
            "MCP_ALLOWED_HOSTS": "127.0.0.1:8080,localhost:8080",
            "MCP_ALLOWED_ORIGINS": "https://trusted.example",
        }
    )
    digest = hashlib.sha256(ephemeral_token.encode("ascii")).digest()
    app = server_mod.create_http_app(cfg, digest)

    assert isinstance(app, HttpSecurityMiddleware)
    assert app.config == cfg
    assert app.token_digest == digest

    if "session_manager" in mcp_cap:
        mgr = mcp_cap["session_manager"]
        assert mgr.json_response is True
        assert mgr.stateless is True
        assert mgr.security_settings.enable_dns_rebinding_protection is True
        assert mgr.security_settings.allowed_hosts == list(cfg.allowed_hosts)
        assert mgr.security_settings.allowed_origins == list(cfg.allowed_origins)

    # Verify ASGI lifespan startup/shutdown completes cleanly.
    async def run_lifespan() -> list[dict[str, Any]]:
        incoming = iter([{"type": "lifespan.startup"}, {"type": "lifespan.shutdown"}])
        sent: list[dict[str, Any]] = []

        async def receive() -> dict[str, Any]:
            return next(incoming)

        async def send(msg: dict[str, Any]) -> None:
            sent.append(msg)

        await app({"type": "lifespan"}, receive, send)
        return sent

    events = asyncio.run(run_lifespan())
    assert {"type": "lifespan.startup.complete"} in events
    assert {"type": "lifespan.shutdown.complete"} in events

    # Verify unauthenticated HTTP request is rejected with 401 by HttpSecurityMiddleware.
    async def send_unauth() -> int:
        status = 0

        async def receive() -> dict[str, Any]:
            return {"type": "http.request", "body": b"{}", "more_body": False}

        async def send(msg: dict[str, Any]) -> None:
            nonlocal status
            if msg["type"] == "http.response.start":
                status = int(msg["status"])

        scope = {
            "type": "http",
            "method": "POST",
            "path": "/mcp",
            "raw_path": b"/mcp",
            "query_string": b"",
            "headers": [
                (b"host", b"127.0.0.1:8080"),
                (b"content-type", b"application/json"),
            ],
            "client": ("127.0.0.1", 50000),
        }
        await app(scope, receive, send)
        return status

    assert asyncio.run(send_unauth()) == 401


def test_run_http_configures_hardened_uvicorn_settings(
    monkeypatch: pytest.MonkeyPatch,
    ephemeral_token: str,
) -> None:
    """NR-M9: server.run_http configures uvicorn with h11, 16384 incomplete event cap, and hardened defaults."""
    server_mod, _, uvicorn_cap = _load_server_module(monkeypatch, force_stub_mcp=False)
    cfg = load_config({"MCP_BIND_HOST": "127.0.0.1", "MCP_BIND_PORT": "9090"})
    digest = hashlib.sha256(ephemeral_token.encode("ascii")).digest()

    server_mod.run_http(cfg, digest)

    assert uvicorn_cap["ran"] is True
    assert isinstance(uvicorn_cap["app"], HttpSecurityMiddleware)
    kwargs = uvicorn_cap["config_kwargs"]
    assert kwargs["host"] == "127.0.0.1"
    assert kwargs["port"] == 9090
    assert kwargs["http"] == "h11"
    assert kwargs["h11_max_incomplete_event_size"] == 16384
    assert kwargs["timeout_keep_alive"] == 5
    assert kwargs["server_header"] is False
    assert kwargs["proxy_headers"] is False
    assert kwargs["access_log"] is False
