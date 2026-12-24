"""Pure-ASGI HTTP security middleware tests (V-05, V-13, V-15..V-25)."""

from __future__ import annotations

import asyncio
import hashlib
import inspect
import json
import secrets
from typing import Any

import pytest

from netrecon_mcp import http_security, sanitize
from netrecon_mcp.config import Config, load_config
from netrecon_mcp.http_security import HttpSecurityMiddleware
from netrecon_mcp.oauth import AuthPrincipal, OAuthForbiddenError


def test_request_context_propagates_identity_and_restores_nested_context():
    outer = http_security.set_request_context(
        AuthPrincipal(auth_mode="bearer"), "outer", "192.0.2.1"
    )
    try:
        principal = AuthPrincipal(
            auth_mode="oauth", iss="https://issuer.example", sub="subject", tid="tenant"
        )
        inner = http_security.set_request_context(principal, "inner", "192.0.2.2")
        try:
            assert http_security.get_request_context().principal is principal
            audit = sanitize.get_request_context()
            assert audit["request_id"] == "inner"
            assert audit["auth_mode"] == "oauth"
            assert audit["sub"] == "subject" and audit["tid"] == "tenant"
        finally:
            http_security.reset_request_context(inner)
        assert sanitize.get_request_context()["request_id"] == "outer"
        assert sanitize.get_request_context()["sub"] is None
    finally:
        http_security.reset_request_context(outer)
    assert http_security.get_request_context() is None
    assert sanitize.get_request_context() is None


async def send_asgi_request(
    app: Any,
    *,
    method: str = "POST",
    path: str = "/mcp",
    raw_path: bytes | None = None,
    query_string: bytes = b"",
    headers: list[tuple[bytes, bytes]] | None = None,
    body: bytes = b"",
    chunks: list[bytes] | None = None,
    chunk_delay: float = 0.0,
    add_content_length: bool = True,
    client: tuple[str, int] = ("127.0.0.1", 54321),
) -> tuple[int, list[tuple[bytes, bytes]], bytes]:
    raw_headers: list[tuple[bytes, bytes]] = list(headers or [])
    if chunks is None and add_content_length:
        has_cl = any(k.lower() == b"content-length" for k, _ in raw_headers)
        if not has_cl:
            raw_headers.append((b"content-length", str(len(body)).encode("ascii")))

    scope: dict[str, Any] = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": raw_path if raw_path is not None else path.encode("ascii", errors="ignore"),
        "query_string": query_string,
        "root_path": "",
        "headers": raw_headers,
        "client": client,
        "server": ("127.0.0.1", 8080),
    }

    body_chunks = list(chunks) if chunks is not None else [body]
    idx = 0

    async def receive() -> dict[str, Any]:
        nonlocal idx
        if chunk_delay > 0:
            await asyncio.sleep(chunk_delay)
        if idx < len(body_chunks):
            chunk = body_chunks[idx]
            idx += 1
            return {
                "type": "http.request",
                "body": chunk,
                "more_body": idx < len(body_chunks),
            }
        return {"type": "http.request", "body": b"", "more_body": False}

    status_code = 0
    response_headers: list[tuple[bytes, bytes]] = []
    response_body = bytearray()

    async def send(message: dict[str, Any]) -> None:
        nonlocal status_code, response_headers
        if message["type"] == "http.response.start":
            status_code = int(message["status"])
            response_headers = [
                (k.lower(), v) for k, v in message.get("headers", [])
            ]
        elif message["type"] == "http.response.body":
            response_body.extend(message.get("body", b""))

    await app(scope, receive, send)
    return status_code, response_headers, bytes(response_body)


def _header_values(headers: list[tuple[bytes, bytes]], name: bytes) -> list[str]:
    target = name.lower()
    return [v.decode("latin-1") for k, v in headers if k.lower() == target]


def _make_echo_app(received_bodies: list[bytes] | None = None) -> Any:
    async def app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] == "lifespan":
            msg = await receive()
            if msg["type"] == "lifespan.startup":
                await send({"type": "lifespan.startup.complete"})
            return

        buf = bytearray()
        while True:
            event = await receive()
            buf.extend(event.get("body", b""))
            if not event.get("more_body", False):
                break
        if received_bodies is not None:
            received_bodies.append(bytes(buf))

        payload = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"ok": True}}).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"server", b"uvicorn-should-be-stripped"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": payload})

    return app


def _valid_headers(
    token: str,
    *,
    host: bytes = b"127.0.0.1:8080",
    content_type: bytes = b"application/json",
    accept: bytes | None = b"application/json",
    origin: bytes | None = None,
) -> list[tuple[bytes, bytes]]:
    hdrs: list[tuple[bytes, bytes]] = [
        (b"host", host),
        (b"authorization", f"Bearer {token}".encode("ascii")),
        (b"content-type", content_type),
    ]
    if accept is not None:
        hdrs.append((b"accept", accept))
    if origin is not None:
        hdrs.append((b"origin", origin))
    return hdrs


def _valid_rpc_body() -> bytes:
    return json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}).encode(
        "utf-8"
    )


def _make_middleware(
    token: str,
    *,
    app: Any = None,
    config: Config | None = None,
    **kwargs: Any,
) -> HttpSecurityMiddleware:
    cfg = config or load_config({})
    digest = hashlib.sha256(token.encode("ascii")).digest()
    return HttpSecurityMiddleware(app or _make_echo_app(), cfg, digest, **kwargs)


def test_lifespan_passthrough(ephemeral_token: str) -> None:
    mw = _make_middleware(ephemeral_token)
    events: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        return {"type": "lifespan.startup"}

    async def send(msg: dict[str, Any]) -> None:
        events.append(msg)

    asyncio.run(mw({"type": "lifespan"}, receive, send))
    assert events == [{"type": "lifespan.startup.complete"}]


def test_valid_request_succeeds_replays_body_and_strips_server_header(
    ephemeral_token: str,
) -> None:
    """Baseline + V-25: Valid request passes through and strips Server response header."""
    seen: list[bytes] = []
    mw = _make_middleware(ephemeral_token, app=_make_echo_app(seen))
    body = _valid_rpc_body()

    status, headers, resp_body = asyncio.run(
        send_asgi_request(mw, headers=_valid_headers(ephemeral_token), body=body)
    )
    assert status == 200
    assert seen == [body]
    assert _header_values(headers, b"server") == []
    assert _header_values(headers, b"access-control-allow-origin") == []
    assert json.loads(resp_body)["result"]["ok"] is True


def test_http_security_uses_constant_time_compare_digest() -> None:
    """V-16: Verify middleware source uses hmac.compare_digest for bearer verification."""
    source = inspect.getsource(http_security)
    assert "compare_digest" in source
    assert "sha256" in source


def test_bearer_auth_rejects_missing_wrong_malformed_duplicate_and_querystring(
    ephemeral_token: str,
) -> None:
    """V-05, V-15, V-16: Missing/wrong/malformed/duplicate/query-string tokens -> 401 + WWW-Authenticate."""
    wrong_token = secrets.token_urlsafe(32)
    mw = _make_middleware(ephemeral_token, global_rate_per_min=100, failed_auth_per_min=100)
    body = _valid_rpc_body()

    bad_header_sets: list[tuple[list[tuple[bytes, bytes]], bytes]] = [
        # Missing Authorization
        ([(b"host", b"127.0.0.1:8080"), (b"content-type", b"application/json")], b""),
        # Wrong token
        (_valid_headers(wrong_token), b""),
        # Malformed schemes
        (
            [
                (b"host", b"127.0.0.1:8080"),
                (b"authorization", f"Basic {ephemeral_token}".encode("ascii")),
                (b"content-type", b"application/json"),
            ],
            b"",
        ),
        (
            [
                (b"host", b"127.0.0.1:8080"),
                (b"authorization", b"Bearer"),
                (b"content-type", b"application/json"),
            ],
            b"",
        ),
        (
            [
                (b"host", b"127.0.0.1:8080"),
                (b"authorization", b"Bearer "),
                (b"content-type", b"application/json"),
            ],
            b"",
        ),
        (
            [
                (b"host", b"127.0.0.1:8080"),
                (b"authorization", f"Bearer {ephemeral_token} extra".encode("ascii")),
                (b"content-type", b"application/json"),
            ],
            b"",
        ),
        # Duplicate Authorization headers
        (
            [
                (b"host", b"127.0.0.1:8080"),
                (b"authorization", f"Bearer {ephemeral_token}".encode("ascii")),
                (b"authorization", f"Bearer {ephemeral_token}".encode("ascii")),
                (b"content-type", b"application/json"),
            ],
            b"",
        ),
        # NR-L2: Non-single-space Bearer separators (tab and double space)
        (
            [
                (b"host", b"127.0.0.1:8080"),
                (b"authorization", f"Bearer\t{ephemeral_token}".encode("ascii")),
                (b"content-type", b"application/json"),
            ],
            b"",
        ),
        (
            [
                (b"host", b"127.0.0.1:8080"),
                (b"authorization", f"Bearer  {ephemeral_token}".encode("ascii")),
                (b"content-type", b"application/json"),
            ],
            b"",
        ),
    ]

    for hdrs, qs in bad_header_sets:
        status, resp_hdrs, _ = asyncio.run(
            send_asgi_request(mw, headers=hdrs, query_string=qs, body=body)
        )
        assert status == 401, f"Expected 401 for headers={hdrs}, qs={qs!r}, got {status}"
        www_auth = _header_values(resp_hdrs, b"www-authenticate")
        assert any("bearer" in val.lower() for val in www_auth)


def test_non_empty_query_string_rejected_400(ephemeral_token: str) -> None:
    """NR-M4: Any non-empty query string on /mcp (including token params) is rejected with 400."""
    mw = _make_middleware(ephemeral_token, global_rate_per_min=100, failed_auth_per_min=100)
    body = _valid_rpc_body()

    cases: list[tuple[list[tuple[bytes, bytes]], bytes]] = [
        (_valid_headers(ephemeral_token), b"foo=1"),
        (_valid_headers(ephemeral_token), f"token={ephemeral_token}".encode("ascii")),
        (
            [(b"host", b"127.0.0.1:8080"), (b"content-type", b"application/json")],
            f"access_token={ephemeral_token}".encode("ascii"),
        ),
    ]
    for hdrs, qs in cases:
        status, _, _ = asyncio.run(
            send_asgi_request(mw, headers=hdrs, query_string=qs, body=body)
        )
        assert status == 400, f"Expected 400 for qs={qs!r}, got {status}"


def test_host_header_dns_rebinding_protection(ephemeral_token: str) -> None:
    """V-17: Missing/duplicate Host -> 400; unlisted Host -> 403; exact allowed Host -> 200."""
    mw = _make_middleware(ephemeral_token)
    body = _valid_rpc_body()

    # Missing Host -> 400
    no_host = [
        (b"authorization", f"Bearer {ephemeral_token}".encode("ascii")),
        (b"content-type", b"application/json"),
    ]
    status, _, _ = asyncio.run(send_asgi_request(mw, headers=no_host, body=body))
    assert status == 400

    # Duplicate Host -> 400
    dup_host = [
        (b"host", b"127.0.0.1:8080"),
        (b"host", b"localhost:8080"),
        (b"authorization", f"Bearer {ephemeral_token}".encode("ascii")),
        (b"content-type", b"application/json"),
    ]
    status, _, _ = asyncio.run(send_asgi_request(mw, headers=dup_host, body=body))
    assert status == 400

    # Unlisted Host -> 403
    for bad_host in (b"evil.example", b"127.0.0.1:9999", b"localhost"):
        status, _, _ = asyncio.run(
            send_asgi_request(
                mw, headers=_valid_headers(ephemeral_token, host=bad_host), body=body
            )
        )
        assert status == 403

    # Case-insensitive exact match -> 200
    status, _, _ = asyncio.run(
        send_asgi_request(
            mw, headers=_valid_headers(ephemeral_token, host=b"LOCALHOST:8080"), body=body
        )
    )
    assert status == 200


def test_origin_allowlist_and_no_cors_wildcard(ephemeral_token: str) -> None:
    """V-18: Foreign/duplicate Origin -> 403; absent/allowed Origin -> 200; never wildcard CORS."""
    cfg = load_config({"MCP_ALLOWED_ORIGINS": "https://trusted.example"})
    mw = _make_middleware(ephemeral_token, config=cfg)
    body = _valid_rpc_body()

    # Foreign Origin -> 403
    status, hdrs, _ = asyncio.run(
        send_asgi_request(
            mw,
            headers=_valid_headers(ephemeral_token, origin=b"https://evil.example"),
            body=body,
        )
    )
    assert status == 403
    assert "*" not in _header_values(hdrs, b"access-control-allow-origin")

    # Duplicate Origin -> 403
    dup_origin = _valid_headers(ephemeral_token, origin=b"https://trusted.example") + [
        (b"origin", b"https://trusted.example")
    ]
    status, _, _ = asyncio.run(send_asgi_request(mw, headers=dup_origin, body=body))
    assert status == 403

    # Absent Origin -> 200
    status, hdrs, _ = asyncio.run(
        send_asgi_request(mw, headers=_valid_headers(ephemeral_token, origin=None), body=body)
    )
    assert status == 200
    assert "*" not in _header_values(hdrs, b"access-control-allow-origin")

    # Allowed Origin -> 200, no wildcard
    status, hdrs, _ = asyncio.run(
        send_asgi_request(
            mw,
            headers=_valid_headers(ephemeral_token, origin=b"https://trusted.example"),
            body=body,
        )
    )
    assert status == 200
    assert "*" not in _header_values(hdrs, b"access-control-allow-origin")


def test_body_size_cap_content_length_and_streamed_overflow(
    ephemeral_token: str,
) -> None:
    """V-19: Body > 64 KiB (declared Content-Length or streamed chunks) -> 413."""
    mw = _make_middleware(ephemeral_token, max_body_bytes=65536)
    oversized = b'{"x":"' + (b"a" * 65540) + b'"}'

    # Declared Content-Length overflow -> 413
    status, _, _ = asyncio.run(
        send_asgi_request(mw, headers=_valid_headers(ephemeral_token), body=oversized)
    )
    assert status == 413

    # Streamed chunk overflow without Content-Length -> 413
    chunks = [b"a" * 20000, b"b" * 20000, b"c" * 20000, b"d" * 10000]
    status, _, _ = asyncio.run(
        send_asgi_request(
            mw,
            headers=_valid_headers(ephemeral_token),
            chunks=chunks,
            add_content_length=False,
        )
    )
    assert status == 413


def test_oversized_headers_rejected_431(ephemeral_token: str) -> None:
    mw = _make_middleware(ephemeral_token, max_header_bytes=16384)
    hdrs = _valid_headers(ephemeral_token) + [(b"x-padding", b"A" * 17000)]
    status, _, _ = asyncio.run(
        send_asgi_request(mw, headers=hdrs, body=_valid_rpc_body())
    )
    assert status == 431


def test_content_encoding_content_type_and_accept_validation(
    ephemeral_token: str,
) -> None:
    """V-20, V-21: Content-Encoding -> 415; wrong Content-Type -> 415; wrong Accept -> 406."""
    mw = _make_middleware(ephemeral_token)
    body = _valid_rpc_body()

    # Content-Encoding rejected -> 415
    hdrs_ce = _valid_headers(ephemeral_token) + [(b"content-encoding", b"gzip")]
    status, _, _ = asyncio.run(send_asgi_request(mw, headers=hdrs_ce, body=body))
    assert status == 415

    # Wrong Content-Type -> 415
    status, _, _ = asyncio.run(
        send_asgi_request(
            mw,
            headers=_valid_headers(ephemeral_token, content_type=b"text/plain"),
            body=body,
        )
    )
    assert status == 415

    # Content-Type with charset -> 200
    status, _, _ = asyncio.run(
        send_asgi_request(
            mw,
            headers=_valid_headers(
                ephemeral_token, content_type=b"application/json; charset=utf-8"
            ),
            body=body,
        )
    )
    assert status == 200

    # Wrong Accept -> 406
    status, _, _ = asyncio.run(
        send_asgi_request(
            mw,
            headers=_valid_headers(ephemeral_token, accept=b"text/html"),
            body=body,
        )
    )
    assert status == 406

    # Accept */* and absent Accept -> 200
    for ok_accept in (b"*/*", b"application/json, text/event-stream", None):
        status, _, _ = asyncio.run(
            send_asgi_request(
                mw,
                headers=_valid_headers(ephemeral_token, accept=ok_accept),
                body=body,
            )
        )
        assert status == 200


def test_path_and_method_enforcement(ephemeral_token: str) -> None:
    """V-22: Unknown path -> 404; non-POST methods -> 405 + Allow: POST."""
    mw = _make_middleware(ephemeral_token)
    hdrs = _valid_headers(ephemeral_token)
    body = _valid_rpc_body()

    for bad_path in ("/", "/health", "/mcp/extra", "/sse"):
        status, _, _ = asyncio.run(
            send_asgi_request(mw, path=bad_path, headers=hdrs, body=body)
        )
        assert status == 404

    for bad_method in ("GET", "DELETE", "PUT", "PATCH"):
        status, resp_hdrs, _ = asyncio.run(
            send_asgi_request(mw, method=bad_method, headers=hdrs, body=b"")
        )
        assert status == 405
        allow_vals = _header_values(resp_hdrs, b"allow")
        assert any("POST" in v for v in allow_vals)


def test_json_depth_batch_and_malformed_json_rejected(ephemeral_token: str) -> None:
    """V-23: JSON depth > 16, JSON-RPC batch array, and malformed JSON -> 400."""
    mw = _make_middleware(ephemeral_token, max_json_depth=16)
    hdrs = _valid_headers(ephemeral_token)

    deep_obj: dict[str, Any] = {"leaf": 1}
    for _ in range(20):
        deep_obj = {"nested": deep_obj}
    status, _, _ = asyncio.run(
        send_asgi_request(mw, headers=hdrs, body=json.dumps(deep_obj).encode("utf-8"))
    )
    assert status == 400

    deep_list_body = b'{"a":' + (b"[" * 20) + b"1" + (b"]" * 20) + b"}"
    status, _, _ = asyncio.run(
        send_asgi_request(mw, headers=hdrs, body=deep_list_body)
    )
    assert status == 400

    batch_body = json.dumps(
        [{"jsonrpc": "2.0", "id": 1, "method": "tools/list"}]
    ).encode("utf-8")
    status, _, _ = asyncio.run(send_asgi_request(mw, headers=hdrs, body=batch_body))
    assert status == 400

    status, _, _ = asyncio.run(
        send_asgi_request(mw, headers=hdrs, body=b"{not-valid-json")
    )
    assert status == 400


def test_slow_body_timeout_408_and_request_timeout_504(ephemeral_token: str) -> None:
    """V-24: Slow request body -> 408; slow downstream handler -> 504."""
    mw_slow_body = _make_middleware(ephemeral_token, body_read_timeout_s=0.15)
    status, _, _ = asyncio.run(
        send_asgi_request(
            mw_slow_body,
            headers=_valid_headers(ephemeral_token),
            chunks=[b'{"jsonrpc":', b'"2.0"}'],
            chunk_delay=0.35,
            add_content_length=False,
        )
    )
    assert status == 408

    async def slow_downstream(scope: dict[str, Any], receive: Any, send: Any) -> None:
        await asyncio.sleep(0.5)

    mw_slow_app = _make_middleware(
        ephemeral_token, app=slow_downstream, request_timeout_s=0.15
    )
    status, _, _ = asyncio.run(
        send_asgi_request(
            mw_slow_app, headers=_valid_headers(ephemeral_token), body=_valid_rpc_body()
        )
    )
    assert status == 504


def test_concurrency_global_rate_and_failed_auth_burst_limits(
    ephemeral_token: str,
) -> None:
    """V-13, V-24: Concurrency cap, global rate cap, and failed-auth burst -> 429 + Retry-After."""

    async def test_concurrency() -> None:
        entered = asyncio.Event()
        release = asyncio.Event()
        in_flight = 0

        async def blocking_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
            nonlocal in_flight
            in_flight += 1
            if in_flight >= 2:
                entered.set()
            await release.wait()
            await send(
                {
                    "type": "http.response.start",
                    "status": 200,
                    "headers": [(b"content-type", b"application/json")],
                }
            )
            await send({"type": "http.response.body", "body": b'{"ok":true}'})

        mw = _make_middleware(
            ephemeral_token,
            app=blocking_app,
            max_concurrent_requests=2,
            global_rate_per_min=100,
        )
        hdrs = _valid_headers(ephemeral_token)
        body = _valid_rpc_body()

        t1 = asyncio.create_task(send_asgi_request(mw, headers=hdrs, body=body))
        t2 = asyncio.create_task(send_asgi_request(mw, headers=hdrs, body=body))
        await asyncio.wait_for(entered.wait(), timeout=2.0)

        status3, resp_hdrs3, _ = await send_asgi_request(mw, headers=hdrs, body=body)
        assert status3 == 429
        assert _header_values(resp_hdrs3, b"retry-after") != []

        release.set()
        res1, res2 = await asyncio.gather(t1, t2)
        assert res1[0] == 200 and res2[0] == 200

    asyncio.run(test_concurrency())

    # Global rate limit
    mw_rate = _make_middleware(ephemeral_token, global_rate_per_min=3)
    hdrs = _valid_headers(ephemeral_token)
    body = _valid_rpc_body()
    for _ in range(3):
        st, _, _ = asyncio.run(send_asgi_request(mw_rate, headers=hdrs, body=body))
        assert st == 200
    st4, hdrs4, _ = asyncio.run(send_asgi_request(mw_rate, headers=hdrs, body=body))
    assert st4 == 429
    assert _header_values(hdrs4, b"retry-after") != []

    # Failed-auth burst limit
    wrong = secrets.token_urlsafe(32)
    mw_auth = _make_middleware(
        ephemeral_token, global_rate_per_min=100, failed_auth_per_min=3
    )
    bad_hdrs = _valid_headers(wrong)
    for _ in range(3):
        st, _, _ = asyncio.run(send_asgi_request(mw_auth, headers=bad_hdrs, body=body))
        assert st == 401
    st_burst, hdrs_burst, _ = asyncio.run(
        send_asgi_request(mw_auth, headers=bad_hdrs, body=body)
    )
    assert st_burst == 429
    assert _header_values(hdrs_burst, b"retry-after") != []


def test_unhandled_downstream_exception_sanitized_500(ephemeral_token: str) -> None:
    """V-25: Unhandled exceptions return sanitized 500 JSON with zero token or traceback leakage."""

    async def crashing_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        raise RuntimeError(f"SecretInternalDetail token={ephemeral_token}")

    mw = _make_middleware(ephemeral_token, app=crashing_app)
    status, headers, resp_body = asyncio.run(
        send_asgi_request(
            mw, headers=_valid_headers(ephemeral_token), body=_valid_rpc_body()
        )
    )
    assert status == 500
    assert _header_values(headers, b"server") == []
    text = resp_body.decode("utf-8", errors="replace")
    assert ephemeral_token not in text
    assert "SecretInternalDetail" not in text
    assert "Traceback" not in text
    # Must be valid JSON
    json.loads(text)


def test_host_header_normalized_to_lowercase_in_downstream_scope(
    ephemeral_token: str,
) -> None:
    """H-03: Uppercase Host header is lowercased in downstream scope without mutating caller scope."""
    seen_hosts: list[bytes] = []

    async def capture_host_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        seen_hosts.extend(v for k, v in scope.get("headers", []) if k.lower() == b"host")
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"content-type", b"application/json")],
            }
        )
        await send({"type": "http.response.body", "body": b'{"ok":true}'})

    mw = _make_middleware(ephemeral_token, app=capture_host_app)
    orig_headers = _valid_headers(ephemeral_token, host=b"LOCALHOST:8080")
    status, _, _ = asyncio.run(
        send_asgi_request(mw, headers=orig_headers, body=_valid_rpc_body())
    )
    assert status == 200
    assert seen_hosts == [b"localhost:8080"]
    assert (b"host", b"LOCALHOST:8080") in orig_headers


def test_unauthenticated_junk_does_not_exhaust_global_rate_limit(
    ephemeral_token: str,
) -> None:
    """M-01: Unauthenticated requests must not consume global_rate_per_min quota for authenticated clients."""
    mw = _make_middleware(
        ephemeral_token, global_rate_per_min=2, failed_auth_per_min=10
    )
    body = _valid_rpc_body()
    wrong_token = secrets.token_urlsafe(32)

    # Send 5 unauthenticated/bad-token requests (more than global_rate_per_min=2)
    for i in range(5):
        st, _, _ = asyncio.run(
            send_asgi_request(
                mw,
                headers=_valid_headers(wrong_token),
                body=body,
                client=(f"192.0.2.{i + 1}", 50000 + i),
            )
        )
        assert st == 401

    # Legitimate authenticated client still gets full global_rate_per_min=2 quota
    auth_hdrs = _valid_headers(ephemeral_token)
    for _ in range(2):
        st, _, _ = asyncio.run(send_asgi_request(mw, headers=auth_hdrs, body=body))
        assert st == 200

    st_over, _, _ = asyncio.run(send_asgi_request(mw, headers=auth_hdrs, body=body))
    assert st_over == 429


def test_x_forwarded_host_spoofing_ignored(ephemeral_token: str) -> None:
    """H-03: X-Forwarded-Host cannot bypass Host allowlist validation."""
    mw = _make_middleware(ephemeral_token)
    body = _valid_rpc_body()

    spoofed = _valid_headers(ephemeral_token, host=b"evil.example:8080") + [
        (b"x-forwarded-host", b"localhost:8080")
    ]
    status, _, _ = asyncio.run(send_asgi_request(mw, headers=spoofed, body=body))
    assert status == 403


def test_origin_null_rejected(ephemeral_token: str) -> None:
    """V-18: Origin: null is rejected even when allowed origins are configured."""
    cfg = load_config({"MCP_ALLOWED_ORIGINS": "https://trusted.example"})
    mw = _make_middleware(ephemeral_token, config=cfg)
    status, _, _ = asyncio.run(
        send_asgi_request(
            mw,
            headers=_valid_headers(ephemeral_token, origin=b"null"),
            body=_valid_rpc_body(),
        )
    )
    assert status == 403


@pytest.mark.parametrize(
    "bad_json",
    [
        b'{"jsonrpc":"2.0","id":1,"value":NaN}',
        b'{"jsonrpc":"2.0","id":1,"value":Infinity}',
        b'{"jsonrpc":"2.0","id":1,"value":-Infinity}',
    ],
)
def test_json_nan_and_infinity_rejected(ephemeral_token: str, bad_json: bytes) -> None:
    """V-23: Non-standard JSON constants NaN, Infinity, and -Infinity are rejected with 400."""
    mw = _make_middleware(ephemeral_token)
    status, _, _ = asyncio.run(
        send_asgi_request(
            mw, headers=_valid_headers(ephemeral_token), body=bad_json
        )
    )
    assert status == 400


def test_auth_failure_emits_log_event_without_leaking_token(
    ephemeral_token: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """M-02: Failed auth emits structured auth_failed log_event to stderr without leaking token."""
    bad_token = secrets.token_urlsafe(32)
    mw = _make_middleware(ephemeral_token)
    status, _, _ = asyncio.run(
        send_asgi_request(
            mw,
            headers=_valid_headers(bad_token),
            body=_valid_rpc_body(),
            client=("198.51.100.7", 43210),
        )
    )
    assert status == 401
    captured = capsys.readouterr()
    assert captured.out == ""
    assert bad_token not in captured.err
    assert ephemeral_token not in captured.err
    events = [json.loads(line) for line in captured.err.splitlines() if line.strip()]
    assert any(
        ev.get("event") == "auth_failed"
        and ev.get("client") == "198.51.100.7"
        and ev.get("status") == "401"
        for ev in events
    )


def test_oversized_raw_path_query_string_and_header_count_rejected_431(
    ephemeral_token: str,
) -> None:
    """NR-M4: Oversized raw_path, oversized query_string, and >64 headers return 431."""
    mw = _make_middleware(ephemeral_token, max_header_bytes=16384)
    hdrs = _valid_headers(ephemeral_token)
    body = _valid_rpc_body()

    status_raw, _, _ = asyncio.run(
        send_asgi_request(
            mw,
            path="/mcp",
            raw_path=b"/mcp" + (b"a" * 17000),
            headers=hdrs,
            body=body,
        )
    )
    assert status_raw == 431

    status_qs, _, _ = asyncio.run(
        send_asgi_request(
            mw,
            path="/mcp",
            query_string=b"q=" + (b"x" * 17000),
            headers=hdrs,
            body=body,
        )
    )
    assert status_qs == 431

    many_headers = hdrs + [(f"x-hdr-{i}".encode("ascii"), b"1") for i in range(65)]
    assert len(many_headers) > 64
    status_cnt, _, _ = asyncio.run(
        send_asgi_request(mw, headers=many_headers, body=body)
    )
    assert status_cnt == 431


@pytest.mark.parametrize(
    "bad_digest",
    [
        b"",
        b"short",
        b"x" * 31,
        b"x" * 33,
        "a" * 32,
        None,
        123,
    ],
)
def test_middleware_rejects_invalid_token_digest(bad_digest: Any) -> None:
    """NR-M5: HttpSecurityMiddleware rejects non-32-byte or non-bytes token_digest."""
    cfg = load_config({})
    with pytest.raises((ValueError, TypeError)):
        HttpSecurityMiddleware(_make_echo_app(), cfg, bad_digest)


def test_failed_auth_ipv6_slash64_bucketing_and_table_saturation_fail_closed(
    ephemeral_token: str,
) -> None:
    """NR-L1: IPv6 addresses in the same /64 share a bucket; saturated table fails closed 429."""
    wrong = secrets.token_urlsafe(32)
    bad_hdrs = _valid_headers(wrong)
    body = _valid_rpc_body()

    # Two IPv6 addresses in the same /64 share the failed-auth bucket.
    mw_v6 = _make_middleware(
        ephemeral_token, global_rate_per_min=100, failed_auth_per_min=2
    )
    for _ in range(2):
        st, _, _ = asyncio.run(
            send_asgi_request(
                mw_v6,
                headers=bad_hdrs,
                body=body,
                client=("2001:db8:abcd:0012::1", 50001),
            )
        )
        assert st == 401

    st_same_64, hdrs_same_64, _ = asyncio.run(
        send_asgi_request(
            mw_v6,
            headers=bad_hdrs,
            body=body,
            client=("2001:db8:abcd:0012::2", 50002),
        )
    )
    assert st_same_64 == 429
    assert _header_values(hdrs_same_64, b"retry-after") != []

    # Different /64 still gets its own bucket.
    st_other_64, _, _ = asyncio.run(
        send_asgi_request(
            mw_v6,
            headers=bad_hdrs,
            body=body,
            client=("2001:db8:abcd:0013::1", 50003),
        )
    )
    assert st_other_64 == 401

    # Saturated failed-auth table fails closed with 429 instead of evicting active keys.
    mw_sat = _make_middleware(
        ephemeral_token,
        global_rate_per_min=100,
        failed_auth_per_min=2,
        max_failed_auth_keys=2,
    )
    for _ in range(2):
        st, _, _ = asyncio.run(
            send_asgi_request(
                mw_sat, headers=bad_hdrs, body=body, client=("198.51.100.1", 51001)
            )
        )
        assert st == 401

    st_second, _, _ = asyncio.run(
        send_asgi_request(
            mw_sat, headers=bad_hdrs, body=body, client=("198.51.100.2", 51002)
        )
    )
    assert st_second == 401

    st_overflow, hdrs_overflow, _ = asyncio.run(
        send_asgi_request(
            mw_sat, headers=bad_hdrs, body=body, client=("198.51.100.3", 51003)
        )
    )
    assert st_overflow == 429
    assert _header_values(hdrs_overflow, b"retry-after") != []

    # First key was not evicted and remains rate-limited.
    st_first_again, _, _ = asyncio.run(
        send_asgi_request(
            mw_sat, headers=bad_hdrs, body=body, client=("198.51.100.1", 51004)
        )
    )
    assert st_first_again == 429


def test_failed_auth_ipv4_mapped_and_ipv6_loopback_use_distinct_buckets(
    ephemeral_token: str,
) -> None:
    """NR-D1: ::ffff:192.0.2.10, ::ffff:198.51.100.7, and ::1 map to distinct failed-auth buckets."""
    wrong = secrets.token_urlsafe(32)
    bad_hdrs = _valid_headers(wrong)
    body = _valid_rpc_body()
    mw = _make_middleware(
        ephemeral_token, global_rate_per_min=200, failed_auth_per_min=10
    )

    for _ in range(10):
        st, _, _ = asyncio.run(
            send_asgi_request(
                mw, headers=bad_hdrs, body=body, client=("::ffff:192.0.2.10", 50001)
            )
        )
        assert st == 401

    st_locked, _, _ = asyncio.run(
        send_asgi_request(
            mw, headers=bad_hdrs, body=body, client=("::ffff:192.0.2.10", 50002)
        )
    )
    assert st_locked == 429

    for other_client in ("::ffff:198.51.100.7", "::1"):
        st_other, _, _ = asyncio.run(
            send_asgi_request(
                mw, headers=bad_hdrs, body=body, client=(other_client, 50003)
            )
        )
        assert st_other == 401, (
            f"Distinct client {other_client} should not be locked out by ::ffff:192.0.2.10"
        )


def test_full_failed_auth_table_allows_valid_token_and_rejects_invalid_with_log(
    ephemeral_token: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """NR-D2: At 1024 full failure buckets, unseen valid Bearer succeeds (200) while invalid gets 429 + log_event."""
    wrong = secrets.token_urlsafe(32)
    bad_hdrs = _valid_headers(wrong)
    good_hdrs = _valid_headers(ephemeral_token)
    body = _valid_rpc_body()
    mw = _make_middleware(
        ephemeral_token,
        global_rate_per_min=2000,
        failed_auth_per_min=10,
        max_failed_auth_keys=1024,
    )

    async def exercise() -> tuple[int, int, list[tuple[bytes, bytes]]]:
        for i in range(1024):
            ip = f"198.18.{i // 256}.{i % 256}"
            st, _, _ = await send_asgi_request(
                mw, headers=bad_hdrs, body=body, client=(ip, 52000 + (i % 1000))
            )
            assert st == 401

        capsys.readouterr()

        st_valid, _, _ = await send_asgi_request(
            mw, headers=good_hdrs, body=body, client=("203.0.113.10", 53001)
        )
        st_invalid, hdrs_invalid, _ = await send_asgi_request(
            mw, headers=bad_hdrs, body=body, client=("203.0.113.11", 53002)
        )
        return st_valid, st_invalid, hdrs_invalid

    st_valid, st_invalid, hdrs_invalid = asyncio.run(exercise())
    assert st_valid == 200
    assert st_invalid == 429
    assert _header_values(hdrs_invalid, b"retry-after") != []

    captured = capsys.readouterr()
    assert captured.out == ""
    events = [json.loads(line) for line in captured.err.splitlines() if line.strip()]
    assert any(
        ev.get("reason") == "failed_auth_table_full" and ev.get("status") == "429"
        for ev in events
    )


def test_omitted_raw_path_with_non_latin1_path_returns_404(
    ephemeral_token: str,
) -> None:
    """NR-D3: Omitted raw_path with non-Latin-1 path='/\\u2603' returns 404 without UnicodeEncodeError."""
    mw = _make_middleware(ephemeral_token)
    body = _valid_rpc_body()
    hdrs = _valid_headers(ephemeral_token) + [
        (b"content-length", str(len(body)).encode("ascii"))
    ]

    scope: dict[str, Any] = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/\u2603",
        "query_string": b"",
        "root_path": "",
        "headers": hdrs,
        "client": ("127.0.0.1", 54321),
        "server": ("127.0.0.1", 8080),
    }
    assert "raw_path" not in scope

    status_code = 0

    async def receive() -> dict[str, Any]:
        return {"type": "http.request", "body": body, "more_body": False}

    async def send(message: dict[str, Any]) -> None:
        nonlocal status_code
        if message["type"] == "http.response.start":
            status_code = int(message["status"])

    asyncio.run(mw(scope, receive, send))
    assert status_code == 404


def test_failed_auth_burst_does_not_lock_out_valid_token_from_same_ip(
    ephemeral_token: str,
) -> None:
    """QA-C2-L4: Failed-auth burst throttles bad tokens (429) without locking out valid Bearer tokens from same IP."""
    wrong = secrets.token_urlsafe(32)
    bad_hdrs = _valid_headers(wrong)
    good_hdrs = _valid_headers(ephemeral_token)
    body = _valid_rpc_body()
    same_ip = ("127.0.0.1", 55000)

    mw = _make_middleware(
        ephemeral_token,
        global_rate_per_min=100,
        failed_auth_per_min=10,
    )

    for _ in range(10):
        st, _, _ = asyncio.run(
            send_asgi_request(mw, headers=bad_hdrs, body=body, client=same_ip)
        )
        assert st == 401

    st_throttled, hdrs_throttled, _ = asyncio.run(
        send_asgi_request(mw, headers=bad_hdrs, body=body, client=same_ip)
    )
    assert st_throttled == 429
    assert _header_values(hdrs_throttled, b"retry-after") != []

    st_valid, _, _ = asyncio.run(
        send_asgi_request(mw, headers=good_hdrs, body=body, client=same_ip)
    )
    assert st_valid == 200

    st_still_throttled, hdrs_still_throttled, _ = asyncio.run(
        send_asgi_request(mw, headers=bad_hdrs, body=body, client=same_ip)
    )
    assert st_still_throttled == 429
    assert _header_values(hdrs_still_throttled, b"retry-after") != []


def test_nr_k_m9_allowed_hosts_env_enforced_in_middleware(
    ephemeral_token: str,
) -> None:
    """NR-K-M9 / QA-K-M3 / T-AllowedHosts / SR-NET-02 / V-17: MCP_ALLOWED_HOSTS env var controls accepted Host headers."""
    cfg = load_config({"MCP_ALLOWED_HOSTS": "mcp.corp.example,127.0.0.1:8080"})
    mw = _make_middleware(ephemeral_token, config=cfg)
    body = _valid_rpc_body()

    st_ok, _, _ = asyncio.run(
        send_asgi_request(
            mw,
            headers=_valid_headers(ephemeral_token, host=b"MCP.CORP.EXAMPLE"),
            body=body,
        )
    )
    assert st_ok == 200

    st_denied, _, _ = asyncio.run(
        send_asgi_request(
            mw,
            headers=_valid_headers(ephemeral_token, host=b"localhost:8080"),
            body=body,
        )
    )
    assert st_denied == 403


def test_nr_k_l1_auth_forbidden_without_principal_logs_empty_identity_fields(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """NR-K-L1 / T-OAuth-Audit403 / SR-AUD-01 / V-OAuth-19: auth_forbidden logs safe empty identity fields when OAuthForbiddenError has principal=None."""
    cfg = load_config(
        {
            "MCP_OAUTH_ISSUERS": "https://idp.example.com/realms/main",
            "MCP_OAUTH_AUDIENCES": "https://mcp.example.com/mcp",
            "MCP_OAUTH_REQUIRED_SCOPES": "netrecon.execute",
            "MCP_PUBLIC_ORIGIN": "https://mcp.example.com",
            "MCP_ALLOWED_HOSTS": "127.0.0.1:8080",
        }
    )

    class _ForbiddenValidator:
        async def validate_token(self, _token: str) -> AuthPrincipal:
            raise OAuthForbiddenError(code="insufficient_scope", message="Forbidden")

    mw = HttpSecurityMiddleware(
        _make_echo_app(),
        cfg,
        oauth_validator=_ForbiddenValidator(),  # type: ignore[arg-type]
    )
    capsys.readouterr()
    status, _, _ = asyncio.run(
        send_asgi_request(
            mw,
            headers=_valid_headers("dummy-oauth-token"),
            body=_valid_rpc_body(),
            client=("198.51.100.88", 55010),
        )
    )
    assert status == 403
    err = capsys.readouterr().err
    events = [json.loads(line) for line in err.splitlines() if line.strip()]
    forbidden = [ev for ev in events if ev.get("event") == "auth_forbidden"]
    assert len(forbidden) == 1
    assert forbidden[0]["status"] == "403"
    assert forbidden[0]["client"] == "198.51.100.88"
    for field in ("iss", "sub", "oid", "tid", "client_id"):
        assert forbidden[0][field] == ""
