"""MCP server and transport lifecycle."""
import json
from typing import Any

import uvicorn
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import CallToolResult, TextContent, Tool

from .config import Config
from .http_security import HttpSecurityMiddleware
from .runner import ConcurrencyLimiter
from .schemas import HTTP_CHECK_OUTPUT_SCHEMA, TOOL_INPUT_SCHEMAS, TOOL_NAMES, TOOL_OUTPUT_SCHEMA
from .tools import execute_tool


def create_server(config: Config) -> Server:
    server = Server("netrecon-mcp")
    limiter = ConcurrencyLimiter()

    @server.list_tools()
    async def list_tools() -> list[Tool]:
        return [Tool(name=name, description=f"Run {name} network lookup",
                     inputSchema=TOOL_INPUT_SCHEMAS[name], outputSchema=HTTP_CHECK_OUTPUT_SCHEMA if name == "http_check" else TOOL_OUTPUT_SCHEMA)
                for name in TOOL_NAMES]

    @server.call_tool(validate_input=False)
    async def call_tool(name: str, arguments: dict[str, Any]) -> CallToolResult:
        result = await execute_tool(name, arguments, config, limiter)
        return CallToolResult(content=[TextContent(type="text", text=json.dumps(result))],
                              structuredContent=result, isError=not result["ok"])

    return server


async def run_stdio(config: Config) -> None:
    server = create_server(config)
    async with stdio_server() as (read, write):
        await server.run(read, write, server.create_initialization_options())


def create_http_app(config: Config, token_digest: bytes) -> HttpSecurityMiddleware:
    server = create_server(config)
    manager = StreamableHTTPSessionManager(
        app=server, json_response=True, stateless=True,
        security_settings=TransportSecuritySettings(
            enable_dns_rebinding_protection=True, allowed_hosts=list(config.allowed_hosts),
            allowed_origins=list(config.allowed_origins)))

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
            await manager.handle_request(scope, receive, send)

    return HttpSecurityMiddleware(app, config, token_digest)


def run_http(config: Config, token_digest: bytes) -> None:
    app = create_http_app(config, token_digest)
    settings = uvicorn.Config(app, host=config.bind_host, port=config.bind_port,
                              server_header=False, date_header=False, proxy_headers=False,
                              access_log=False, limit_concurrency=16, http="h11", ws="none",
                              h11_max_incomplete_event_size=16384, timeout_keep_alive=5)
    uvicorn.Server(settings).run()
