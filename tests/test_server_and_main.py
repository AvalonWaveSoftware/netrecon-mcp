"""CLI entrypoint (__main__) and MCP server / uvicorn wiring tests (NR-M9)."""

from __future__ import annotations

import asyncio
import importlib
import importlib.util
import json
import sys
import types
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any

import pytest
from oauth_helpers import (
    cached_rsa_keypair,
    make_oauth_config,
    make_oauth_env,
    make_oauth_validator,
    mint_jwt,
)

from netrecon_mcp import __main__ as cli_main
from netrecon_mcp.config import load_config
from netrecon_mcp.http_security import HttpSecurityMiddleware
from netrecon_mcp.schemas import (
    HTTP_CHECK_OUTPUT_SCHEMA,
    TOOL_INPUT_SCHEMAS,
    TOOL_NAMES,
    TOOL_OUTPUT_SCHEMA,
)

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


def test_main_starts_oauth_http_server(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_mcp_env(monkeypatch)
    for name, value in {
        "MCP_OAUTH_ISSUERS": "https://issuer.example",
        "MCP_OAUTH_AUDIENCES": "netrecon",
        "MCP_OAUTH_REQUIRED_SCOPES": "scan",
        "MCP_PUBLIC_ORIGIN": "https://mcp.example",
        "MCP_ALLOWED_HOSTS": "mcp.example,127.0.0.1:8080",
    }.items():
        monkeypatch.setenv(name, value)
    captured: list[Any] = []
    fake_server = types.ModuleType("netrecon_mcp.server")
    fake_server.run_http = lambda config: captured.append(config)  # type: ignore[attr-defined]
    fake_server.run_stdio = lambda config: None  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "netrecon_mcp.server", fake_server)
    cli_main.main()
    assert len(captured) == 1
    assert captured[0].oauth_enabled is True
    assert captured[0].allowed_hosts == ("mcp.example", "127.0.0.1:8080")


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
            return {"init": "ok"}

        async def run(self, read: Any, write: Any, options: Any) -> None:
            captured["stdio_ran"] = True
            captured["stdio_args"] = (read, write, options)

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
            self.handled_requests = 0
            captured["session_manager"] = self

        @asynccontextmanager
        async def run(self) -> Any:
            self.run_entered = True
            if captured.get("fail_on_startup"):
                raise RuntimeError(captured["fail_on_startup"])
            try:
                yield
            finally:
                self.run_exited = True
                if captured.get("fail_on_shutdown"):
                    raise RuntimeError(captured["fail_on_shutdown"])

        async def handle_request(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
            self.handled_requests += 1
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
        yield ("fake_read", "fake_write")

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
    monkeypatch.setitem(sys.modules, "netrecon_mcp.server", sys.modules.get("netrecon_mcp.server"))
    monkeypatch.delitem(sys.modules, "netrecon_mcp.server", raising=False)
    server_mod = importlib.import_module("netrecon_mcp.server")
    return server_mod, mcp_captured, uvicorn_captured


@pytest.mark.parametrize(
    "bad_env",
    [
        {},
        {"MCP_TRANSPORT": "invalid"},
        {"MCP_BIND_PORT": "99999"},
        {"MCP_BIND_HOST": "localhost"},
        {"MCP_ALLOWED_HOSTS": "*"},
        {"MCP_TOKEN_FILE": "/tmp/tok"},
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


def test_main_dispatches_streamable_http_and_stdio(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """NR-M9: __main__.main() dispatches valid streamable-http (OAuth) and stdio configurations."""
    calls: list[tuple[str, Any]] = []

    fake_server_mod = types.ModuleType("netrecon_mcp.server")

    def fake_run_http(config: Any) -> None:
        calls.append(("http", config))

    async def fake_run_stdio(config: Any) -> None:
        calls.append(("stdio", config))

    fake_server_mod.run_http = fake_run_http  # type: ignore[attr-defined]
    fake_server_mod.run_stdio = fake_run_stdio  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "netrecon_mcp.server", fake_server_mod)

    _clear_mcp_env(monkeypatch)
    for k, v in make_oauth_env().items():
        monkeypatch.setenv(k, v)
    monkeypatch.setenv("MCP_TRANSPORT", "streamable-http")
    cli_main.main()

    assert len(calls) == 1
    assert calls[0][0] == "http"
    assert calls[0][1].transport == "streamable-http"
    assert calls[0][1].oauth_enabled is True

    _clear_mcp_env(monkeypatch)
    monkeypatch.setenv("MCP_TRANSPORT", "stdio")
    cli_main.main()
    assert len(calls) == 2
    assert calls[1][0] == "stdio"
    assert calls[1][1].transport == "stdio"
    assert calls[1][1].oauth_enabled is False


def test_create_server_registers_all_tools_and_enforces_execution(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """NR-M9: server.create_server registers all 6 tools with strict schemas and executes cleanly."""
    server_mod, _, _ = _load_server_module(monkeypatch, force_stub_mcp=False)
    cfg = load_config({"MCP_TRANSPORT": "stdio"})
    srv = server_mod.create_server(cfg)
    assert srv.name == "netrecon-mcp"

    stub_mod, mcp_cap, _ = _load_server_module(monkeypatch, force_stub_mcp=True)
    stub_srv = stub_mod.create_server(cfg)
    assert stub_srv.name == "netrecon-mcp"
    assert mcp_cap["server"] is stub_srv
    assert stub_srv.validate_input is False

    tools = asyncio.run(stub_srv.list_tools_handler())
    assert len(tools) == 6
    assert tuple(t.name for t in tools) == TOOL_NAMES
    assert "http_check" in TOOL_NAMES
    for tool in tools:
        assert tool.inputSchema == TOOL_INPUT_SCHEMAS[tool.name]
        expected_output = (
            HTTP_CHECK_OUTPUT_SCHEMA if tool.name == "http_check" else TOOL_OUTPUT_SCHEMA
        )
        assert tool.outputSchema == expected_output

    denied_res = asyncio.run(stub_srv.call_tool_handler("ping", {"target": "127.0.0.1"}))
    assert denied_res.isError is True
    assert denied_res.structuredContent is not None
    assert denied_res.structuredContent["ok"] is False
    assert denied_res.structuredContent["untrusted_output"] is True
    assert denied_res.structuredContent["error"]["code"] == "TARGET_DENIED"
    assert json.loads(denied_res.content[0].text) == denied_res.structuredContent

    http_denied = asyncio.run(
        stub_srv.call_tool_handler(
            "http_check", {"url": "http://169.254.169.254/latest/meta-data/", "method": "GET"}
        )
    )
    assert http_denied.isError is True
    assert http_denied.structuredContent is not None
    assert http_denied.structuredContent["ok"] is False
    assert http_denied.structuredContent["tool"] == "http_check"
    assert http_denied.structuredContent["exit_code"] is None
    assert http_denied.structuredContent["stdout"] == ""
    assert http_denied.structuredContent["stderr"] == ""
    assert http_denied.structuredContent["untrusted_output"] is True
    assert http_denied.structuredContent["error"]["code"] == "TARGET_DENIED"
    assert isinstance(http_denied.structuredContent["data"], dict)
    assert json.loads(http_denied.content[0].text) == http_denied.structuredContent


def test_run_stdio_invokes_stdio_server_and_runs_mcp_server(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """NR-M9: server.run_stdio creates the MCP server and runs it over stdio_server."""
    stub_mod, mcp_cap, _ = _load_server_module(monkeypatch, force_stub_mcp=True)
    cfg = load_config({"MCP_TRANSPORT": "stdio"})

    asyncio.run(stub_mod.run_stdio(cfg))

    assert mcp_cap["stdio_ran"] is True
    assert mcp_cap["stdio_args"] == ("fake_read", "fake_write", {"init": "ok"})
    assert mcp_cap["server"].name == "netrecon-mcp"


def test_create_http_app_wraps_middleware_and_handles_lifespan(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """NR-M9: server.create_http_app wires HttpSecurityMiddleware, security settings, and lifespan."""
    server_mod, _, _ = _load_server_module(monkeypatch, force_stub_mcp=False)
    _priv, jwk = cached_rsa_keypair("key-1")
    cfg = make_oauth_config(
        allowed_hosts="127.0.0.1:8080,localhost:8080",
        allowed_origins="https://trusted.example",
    )
    validator = make_oauth_validator(cfg, [jwk])

    captured_mgr_kwargs: dict[str, Any] = {}
    orig_mgr_cls = server_mod.StreamableHTTPSessionManager

    def spy_mgr(*args: Any, **kwargs: Any) -> Any:
        captured_mgr_kwargs.update(kwargs)
        return orig_mgr_cls(*args, **kwargs)

    monkeypatch.setattr(server_mod, "StreamableHTTPSessionManager", spy_mgr)
    app = server_mod.create_http_app(cfg, oauth_validator=validator)

    assert isinstance(app, HttpSecurityMiddleware)
    assert app.config == cfg
    assert app.oauth_validator is validator

    assert captured_mgr_kwargs["json_response"] is True
    assert captured_mgr_kwargs["stateless"] is True
    sec = captured_mgr_kwargs["security_settings"]
    assert sec.enable_dns_rebinding_protection is True
    assert sec.allowed_hosts == list(cfg.allowed_hosts)
    assert sec.allowed_origins == list(cfg.allowed_origins)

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


def test_create_http_app_authenticated_post_reaches_manager_handle_request(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """NR-M9: Authenticated OAuth POST /mcp through create_http_app() reaches manager.handle_request."""
    stub_mod, mcp_cap, _ = _load_server_module(monkeypatch, force_stub_mcp=True)
    priv, jwk = cached_rsa_keypair("key-1")
    cfg = make_oauth_config(allowed_hosts="127.0.0.1:8080,localhost:8080")
    validator = make_oauth_validator(cfg, [jwk])
    token = mint_jwt(priv)
    app = stub_mod.create_http_app(cfg, oauth_validator=validator)

    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}).encode(
        "utf-8"
    )

    async def send_auth() -> tuple[int, bytes]:
        status = 0
        resp_body = bytearray()
        delivered = False

        async def receive() -> dict[str, Any]:
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": body, "more_body": False}
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(msg: dict[str, Any]) -> None:
            nonlocal status
            if msg["type"] == "http.response.start":
                status = int(msg["status"])
            elif msg["type"] == "http.response.body":
                resp_body.extend(msg.get("body", b""))

        scope = {
            "type": "http",
            "method": "POST",
            "path": "/mcp",
            "raw_path": b"/mcp",
            "query_string": b"",
            "headers": [
                (b"host", b"127.0.0.1:8080"),
                (b"authorization", f"Bearer {token}".encode("ascii")),
                (b"content-type", b"application/json"),
                (b"accept", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
            ],
            "client": ("127.0.0.1", 50001),
        }
        await app(scope, receive, send)
        return status, bytes(resp_body)

    status, resp_bytes = asyncio.run(send_auth())
    assert status == 200
    assert mcp_cap["session_manager"].handled_requests == 1
    assert json.loads(resp_bytes)["result"]["ok"] is True


def test_create_http_app_lifespan_startup_and_shutdown_failures_sanitized(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """NR-M9: Lifespan startup and shutdown failures emit generic sanitized messages."""
    _priv, jwk = cached_rsa_keypair("key-1")
    cfg = make_oauth_config()
    validator = make_oauth_validator(cfg, [jwk])
    leak_marker = "secret-marker-9876543210"

    # 1. Startup failure emits lifespan.startup.failed with generic message (no secret leak).
    stub_mod, mcp_cap, _ = _load_server_module(monkeypatch, force_stub_mcp=True)
    mcp_cap["fail_on_startup"] = f"SensitiveStartupSecret detail={leak_marker}"
    app_start = stub_mod.create_http_app(cfg, oauth_validator=validator)

    sent_startup: list[dict[str, Any]] = []

    async def run_failing_startup() -> None:
        incoming = iter([{"type": "lifespan.startup"}])

        async def receive() -> dict[str, Any]:
            return next(incoming)

        async def send(msg: dict[str, Any]) -> None:
            sent_startup.append(msg)

        await app_start({"type": "lifespan"}, receive, send)

    with pytest.raises(RuntimeError):
        asyncio.run(run_failing_startup())

    startup_failed = [e for e in sent_startup if e.get("type") == "lifespan.startup.failed"]
    assert len(startup_failed) == 1
    assert not any(e.get("type") == "lifespan.startup.complete" for e in sent_startup)
    start_msg = str(startup_failed[0].get("message", ""))
    assert start_msg != ""
    assert "SensitiveStartupSecret" not in start_msg
    assert leak_marker not in start_msg
    assert "Traceback" not in start_msg

    # 2. Shutdown failure emits lifespan.shutdown.failed with generic message (no secret leak).
    stub_mod2, mcp_cap2, _ = _load_server_module(monkeypatch, force_stub_mcp=True)
    mcp_cap2["fail_on_shutdown"] = f"SensitiveShutdownSecret detail={leak_marker}"
    app_stop = stub_mod2.create_http_app(cfg, oauth_validator=validator)

    sent_shutdown: list[dict[str, Any]] = []

    async def run_failing_shutdown() -> None:
        incoming = iter([{"type": "lifespan.startup"}, {"type": "lifespan.shutdown"}])

        async def receive() -> dict[str, Any]:
            return next(incoming)

        async def send(msg: dict[str, Any]) -> None:
            sent_shutdown.append(msg)

        await app_stop({"type": "lifespan"}, receive, send)

    with pytest.raises(RuntimeError):
        asyncio.run(run_failing_shutdown())

    assert {"type": "lifespan.startup.complete"} in sent_shutdown
    shutdown_failed = [e for e in sent_shutdown if e.get("type") == "lifespan.shutdown.failed"]
    assert len(shutdown_failed) == 1
    assert not any(e.get("type") == "lifespan.shutdown.complete" for e in sent_shutdown)
    stop_msg = str(shutdown_failed[0].get("message", ""))
    assert stop_msg != ""
    assert "SensitiveShutdownSecret" not in stop_msg
    assert leak_marker not in stop_msg
    assert "Traceback" not in stop_msg


def test_run_http_configures_hardened_uvicorn_settings(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """NR-M9: server.run_http configures uvicorn with h11, 16384 incomplete event cap, and hardened defaults."""
    server_mod, _, uvicorn_cap = _load_server_module(monkeypatch, force_stub_mcp=False)
    _priv, jwk = cached_rsa_keypair("key-1")
    cfg = make_oauth_config(extra={"MCP_BIND_HOST": "127.0.0.1", "MCP_BIND_PORT": "9090"})
    validator = make_oauth_validator(cfg, [jwk])

    server_mod.run_http(cfg, oauth_validator=validator)

    assert uvicorn_cap["ran"] is True
    assert isinstance(uvicorn_cap["app"], HttpSecurityMiddleware)
    kwargs = uvicorn_cap["config_kwargs"]
    assert kwargs["host"] == "127.0.0.1"
    assert kwargs["port"] == 9090
    assert kwargs["http"] == "h11"
    assert kwargs["h11_max_incomplete_event_size"] == 16384
    assert kwargs["timeout_keep_alive"] == 5
    assert kwargs["server_header"] is False
    assert kwargs["date_header"] is False
    assert kwargs["proxy_headers"] is False
    assert kwargs["access_log"] is False
    assert kwargs["limit_concurrency"] == 16
    assert kwargs["ws"] == "none"
