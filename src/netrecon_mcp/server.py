"""MCP server and transport lifecycle."""

import json
from typing import Any

import uvicorn
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import CallToolResult, TextContent, Tool

from .config import Config, ConfigError
from .http_security import (
    HttpSecurityMiddleware,
    get_request_context,
    reset_request_context,
    set_request_context,
)
from .oauth import AuthPrincipal, OAuthValidator
from .runner import ConcurrencyLimiter
from .sanitize import log_event
from .schemas import HTTP_CHECK_OUTPUT_SCHEMA, TOOL_INPUT_SCHEMAS, TOOL_NAMES, TOOL_OUTPUT_SCHEMA
from .tools import execute_tool

TOOL_DESCRIPTIONS: dict[str, str] = {
    "ping": (
        "Check host reachability with 4 ICMP echo requests to a single validated IP address or "
        "hostname (resolved once and IP-pinned, numeric output, 12s timeout). Blocked against "
        "self-protected addresses; requires unprivileged ICMP socket support."
    ),
    "nmap_scan": (
        "Run an unprivileged TCP connect port scan (-sT -Pn -n) against a single validated IP, "
        "hostname, or CIDR target for 1 to 20 unique ports (1-65535), with no scripts, OS "
        "detection, or file I/O (30s timeout). Blocked against self-protected addresses."
    ),
    "dig_lookup": (
        "Query DNS records for a validated ASCII domain name (including underscore labels) using "
        "an allowlisted record type (A, AAAA, CNAME, MX, NS, PTR, SOA, TXT, CAA, SRV). Zone "
        "transfers (AXFR/IXFR) are disallowed; 8s timeout."
    ),
    "whois_lookup": (
        "Query domain registration WHOIS data for a validated domain name (at least two labels, "
        "non-IP). Resolves and pins the WHOIS server IP, follows at most one validated referral "
        "hop, and enforces a 15s timeout."
    ),
    "tracepath": (
        "Discover the network path and MTU to a single validated IP address or hostname "
        "(resolved once and IP-pinned) with numeric output, a maximum of 12 hops, and a 30s "
        "timeout. Blocked against self-protected addresses."
    ),
    "http_check": (
        "Send an HTTP or HTTPS GET or HEAD request to a validated URL and return status, headers, "
        "final URL, elapsed time, redirect count, and TLS info. Supports 0 to 3 redirects and "
        "1s to 20s timeout; pins resolved IPs and blocks self-protected addresses."
    ),
}


def create_server(config: Config) -> Server:
    server = Server("netrecon-mcp")
    limiter = ConcurrencyLimiter()

    @server.list_tools()
    async def list_tools() -> list[Tool]:
        return [
            Tool(
                name=name,
                description=TOOL_DESCRIPTIONS[name],
                inputSchema=TOOL_INPUT_SCHEMAS[name],
                outputSchema=(
                    HTTP_CHECK_OUTPUT_SCHEMA if name == "http_check" else TOOL_OUTPUT_SCHEMA
                ),
            )
            for name in TOOL_NAMES
        ]

    @server.call_tool(validate_input=False)
    async def call_tool(name: str, arguments: dict[str, Any]) -> CallToolResult:
        ctx = get_request_context()
        if ctx is not None:
            log_event(
                "tool_dispatch",
                tool=name if name in TOOL_NAMES else "unknown",
                auth_mode=ctx.principal.auth_mode,
                request_id=ctx.request_id,
                client_ip=ctx.client_ip,
                sub=ctx.principal.sub or "",
                oid=ctx.principal.oid or "",
            )
        result = await execute_tool(name, arguments, config, limiter)
        return CallToolResult(
            content=[TextContent(type="text", text=json.dumps(result))],
            structuredContent=result,
            isError=not result["ok"],
        )

    return server


async def run_stdio(config: Config) -> None:
    server = create_server(config)
    async with stdio_server() as (read, write):
        await server.run(read, write, server.create_initialization_options())


def create_http_app(
    config: Config,
    *,
    oauth_validator: OAuthValidator | None = None,
) -> HttpSecurityMiddleware:
    if not config.oauth_enabled:
        raise ConfigError("OAuth 2.0 authentication must be configured for HTTP transport")

    server = create_server(config)
    manager = StreamableHTTPSessionManager(
        app=server,
        json_response=True,
        stateless=True,
        security_settings=TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=list(config.allowed_hosts),
            allowed_origins=list(config.allowed_origins),
        ),
    )

    async def app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] == "lifespan":
            message = await receive()
            if message["type"] != "lifespan.startup":
                return
            startup_complete = False
            try:
                async with manager.run():
                    await send({"type": "lifespan.startup.complete"})
                    startup_complete = True
                    while True:
                        message = await receive()
                        if message["type"] == "lifespan.shutdown":
                            break
                await send({"type": "lifespan.shutdown.complete"})
            except Exception:
                phase = "shutdown" if startup_complete else "startup"
                await send({"type": f"lifespan.{phase}.failed", "message": "Lifecycle failed"})
                raise
        elif scope["type"] == "http":
            auth_info = scope.get("netrecon_auth")
            if (
                not isinstance(auth_info, dict)
                or not isinstance(auth_info.get("principal"), AuthPrincipal)
                or not isinstance(auth_info.get("request_id"), str)
                or not isinstance(auth_info.get("client_ip"), str)
            ):
                body = json.dumps({"error": "unauthorized"}).encode("utf-8")
                await send(
                    {
                        "type": "http.response.start",
                        "status": 401,
                        "headers": [
                            (b"content-type", b"application/json"),
                            (b"content-length", str(len(body)).encode("ascii")),
                            (b"www-authenticate", b"Bearer"),
                        ],
                    }
                )
                await send({"type": "http.response.body", "body": body})
                return
            ctx_tokens = set_request_context(
                auth_info["principal"], auth_info["request_id"], auth_info["client_ip"]
            )
            try:
                await manager.handle_request(scope, receive, send)
            finally:
                reset_request_context(ctx_tokens)

    return HttpSecurityMiddleware(
        app, config, oauth_validator=oauth_validator
    )


def run_http(
    config: Config,
    *,
    oauth_validator: OAuthValidator | None = None,
) -> None:
    app = create_http_app(config, oauth_validator=oauth_validator)
    settings = uvicorn.Config(
        app,
        host=config.bind_host,
        port=config.bind_port,
        server_header=False,
        date_header=False,
        proxy_headers=False,
        access_log=False,
        limit_concurrency=16,
        http="h11",
        ws="none",
        h11_max_incomplete_event_size=16384,
        timeout_keep_alive=5,
    )
    uvicorn.Server(settings).run()
