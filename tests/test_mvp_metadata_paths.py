"""MVP RFC 9728 protected-resource metadata path and WWW-Authenticate tests (AC8, AC9)."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import pytest
from oauth_helpers import (
    ISSUER_GENERIC,
    PUBLIC_ORIGIN,
    cached_rsa_keypair,
    make_oauth_config,
    make_oauth_validator,
    mint_jwt,
)

from netrecon_mcp.http_security import HttpSecurityMiddleware

METADATA_PATH_ROOT = "/.well-known/oauth-protected-resource"
METADATA_PATH_MCP = "/.well-known/oauth-protected-resource/mcp"
BOTH_METADATA_PATHS = (METADATA_PATH_ROOT, METADATA_PATH_MCP)


async def _send_asgi_request(
    app: Any,
    *,
    method: str = "GET",
    path: str = METADATA_PATH_ROOT,
    query_string: bytes = b"",
    headers: list[tuple[bytes, bytes]] | None = None,
    body: bytes = b"",
    client: tuple[str, int] = ("127.0.0.1", 54321),
) -> tuple[int, list[tuple[bytes, bytes]], bytes]:
    raw_headers = list(headers or [])
    if method == "POST" and not any(k.lower() == b"content-length" for k, _ in raw_headers):
        raw_headers.append((b"content-length", str(len(body)).encode("ascii")))

    scope: dict[str, Any] = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii", errors="ignore"),
        "query_string": query_string,
        "root_path": "",
        "headers": raw_headers,
        "client": client,
        "server": ("127.0.0.1", 8080),
    }
    sent_body = False

    async def receive() -> dict[str, Any]:
        nonlocal sent_body
        if not sent_body:
            sent_body = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.request", "body": b"", "more_body": False}

    status = 0
    resp_headers: list[tuple[bytes, bytes]] = []
    resp_body = bytearray()

    async def send(msg: dict[str, Any]) -> None:
        nonlocal status, resp_headers
        if msg["type"] == "http.response.start":
            status = int(msg["status"])
            resp_headers = [(k.lower(), v) for k, v in msg.get("headers", [])]
        elif msg["type"] == "http.response.body":
            resp_body.extend(msg.get("body", b""))

    await app(scope, receive, send)
    return status, resp_headers, bytes(resp_body)


def _header_values(headers: list[tuple[bytes, bytes]], name: bytes) -> list[str]:
    target = name.lower()
    return [v.decode("latin-1") for k, v in headers if k.lower() == target]


def _make_ok_app() -> Any:
    async def app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        while True:
            event = await receive()
            if not event.get("more_body", False):
                break
        payload = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"ok": True}}).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"content-type", b"application/json")],
            }
        )
        await send({"type": "http.response.body", "body": payload})

    return app


def _make_middleware(
    *,
    public_origin: str = PUBLIC_ORIGIN,
    allowed_hosts: str = "127.0.0.1:8080,localhost:8080,mcp.example.com",
    allowed_origins: str = "https://trusted.example",
    scopes: str = "netrecon.execute,netrecon.read",
    discovery_rate_per_min: int = 30,
) -> tuple[HttpSecurityMiddleware, str]:
    priv, jwk = cached_rsa_keypair("key-1")
    cfg = make_oauth_config(
        issuers=ISSUER_GENERIC,
        scopes=scopes,
        public_origin=public_origin,
        allowed_hosts=allowed_hosts,
        allowed_origins=allowed_origins,
    )
    validator = make_oauth_validator(cfg, [jwk])
    mw = HttpSecurityMiddleware(
        _make_ok_app(),
        cfg,
        oauth_validator=validator,
        discovery_rate_per_min=discovery_rate_per_min,
        global_rate_per_min=100,
    )
    token = mint_jwt(priv, scp="netrecon.execute netrecon.read")
    return mw, token


def test_both_metadata_paths_return_200_with_identical_json_document() -> None:
    """AC8: Both metadata paths return 200 with identical canonical RFC 9728 JSON."""
    mw, _ = _make_middleware()
    expected_doc = {
        "resource": f"{PUBLIC_ORIGIN}/mcp",
        "authorization_servers": [ISSUER_GENERIC],
        "scopes_supported": ["netrecon.execute", "netrecon.read"],
        "bearer_methods_supported": ["header"],
    }

    st_root, hdrs_root, body_root = asyncio.run(
        _send_asgi_request(
            mw,
            method="GET",
            path=METADATA_PATH_ROOT,
            headers=[
                (b"host", b"mcp.example.com"),
                (b"x-forwarded-host", b"evil.attacker.example"),
                (b"x-forwarded-proto", b"http"),
            ],
        )
    )
    st_mcp, hdrs_mcp, body_mcp = asyncio.run(
        _send_asgi_request(
            mw,
            method="GET",
            path=METADATA_PATH_MCP,
            headers=[
                (b"host", b"mcp.example.com"),
                (b"x-forwarded-host", b"evil.attacker.example"),
                (b"x-forwarded-proto", b"http"),
            ],
        )
    )

    assert st_root == 200
    assert st_mcp == 200
    assert body_root == body_mcp
    assert json.loads(body_root) == expected_doc
    assert json.loads(body_mcp) == expected_doc
    assert _header_values(hdrs_root, b"cache-control") == ["no-store"]
    assert _header_values(hdrs_mcp, b"cache-control") == ["no-store"]


@pytest.mark.parametrize("path", BOTH_METADATA_PATHS)
@pytest.mark.parametrize("bad_method", ["POST", "PUT", "DELETE", "PATCH", "HEAD"])
def test_both_metadata_paths_reject_non_get_with_405(path: str, bad_method: str) -> None:
    """AC8: Both metadata paths reject non-GET methods with 405 and Allow: GET."""
    mw, _ = _make_middleware()
    status, resp_hdrs, _ = asyncio.run(
        _send_asgi_request(
            mw,
            method=bad_method,
            path=path,
            headers=[(b"host", b"mcp.example.com")],
        )
    )
    assert status == 405
    assert _header_values(resp_hdrs, b"allow") == ["GET"]


@pytest.mark.parametrize("path", BOTH_METADATA_PATHS)
def test_both_metadata_paths_enforce_host_origin_and_query_string(path: str) -> None:
    """AC8: Both metadata paths reject bad Host (403), bad Origin (403), and query strings (400)."""
    mw, _ = _make_middleware(allowed_origins="https://trusted.example")

    # Missing or duplicate Host -> 400
    st_no_host, _, _ = asyncio.run(_send_asgi_request(mw, method="GET", path=path, headers=[]))
    assert st_no_host == 400

    st_dup_host, _, _ = asyncio.run(
        _send_asgi_request(
            mw,
            method="GET",
            path=path,
            headers=[(b"host", b"mcp.example.com"), (b"host", b"localhost:8080")],
        )
    )
    assert st_dup_host == 400

    # Bad Host -> 403
    st_bad_host, _, _ = asyncio.run(
        _send_asgi_request(
            mw,
            method="GET",
            path=path,
            headers=[(b"host", b"evil.example")],
        )
    )
    assert st_bad_host == 403

    # Bad Origin / null Origin / duplicate Origin -> 403
    for bad_origin_hdrs in (
        [(b"host", b"mcp.example.com"), (b"origin", b"https://evil.example")],
        [(b"host", b"mcp.example.com"), (b"origin", b"null")],
        [
            (b"host", b"mcp.example.com"),
            (b"origin", b"https://trusted.example"),
            (b"origin", b"https://trusted.example"),
        ],
    ):
        st_bad_origin, _, _ = asyncio.run(
            _send_asgi_request(mw, method="GET", path=path, headers=bad_origin_hdrs)
        )
        assert st_bad_origin == 403

    # Allowed Origin -> 200
    st_ok_origin, _, _ = asyncio.run(
        _send_asgi_request(
            mw,
            method="GET",
            path=path,
            headers=[
                (b"host", b"mcp.example.com"),
                (b"origin", b"https://trusted.example"),
            ],
        )
    )
    assert st_ok_origin == 200

    # Query string -> 400
    st_qs, _, _ = asyncio.run(
        _send_asgi_request(
            mw,
            method="GET",
            path=path,
            query_string=b"foo=1",
            headers=[(b"host", b"mcp.example.com")],
        )
    )
    assert st_qs == 400


@pytest.mark.parametrize("first_path,second_path", [
    (METADATA_PATH_ROOT, METADATA_PATH_MCP),
    (METADATA_PATH_MCP, METADATA_PATH_ROOT),
])
def test_both_metadata_paths_enforce_discovery_rate_limit_identically(
    first_path: str,
    second_path: str,
) -> None:
    """AC8: Both metadata paths share identical discovery rate-limit enforcement isolated from /mcp."""
    mw, valid_token = _make_middleware(discovery_rate_per_min=2)
    client = ("198.51.100.44", 51000)

    st1, _, _ = asyncio.run(
        _send_asgi_request(
            mw,
            method="GET",
            path=first_path,
            headers=[(b"host", b"mcp.example.com")],
            client=client,
        )
    )
    assert st1 == 200

    st2, _, _ = asyncio.run(
        _send_asgi_request(
            mw,
            method="GET",
            path=second_path,
            headers=[(b"host", b"mcp.example.com")],
            client=client,
        )
    )
    assert st2 == 200

    # Both paths are now rate-limited with 429 + Retry-After for this client IP.
    for blocked_path in BOTH_METADATA_PATHS:
        st_limited, resp_hdrs, _ = asyncio.run(
            _send_asgi_request(
                mw,
                method="GET",
                path=blocked_path,
                headers=[(b"host", b"mcp.example.com")],
                client=client,
            )
        )
        assert st_limited == 429
        assert _header_values(resp_hdrs, b"retry-after") != []

    # Authenticated /mcp from the same IP remains unaffected by discovery rate limit.
    rpc = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}).encode(
        "utf-8"
    )
    st_mcp, _, _ = asyncio.run(
        _send_asgi_request(
            mw,
            method="POST",
            path="/mcp",
            headers=[
                (b"host", b"mcp.example.com"),
                (b"authorization", f"Bearer {valid_token}".encode("ascii")),
                (b"content-type", b"application/json"),
                (b"accept", b"application/json"),
            ],
            body=rpc,
            client=client,
        )
    )
    assert st_mcp == 200


@pytest.mark.parametrize(
    "public_origin",
    [
        PUBLIC_ORIGIN,
        "https://netrecon.corp.example:8443",
    ],
)
def test_unauthenticated_mcp_request_returns_401_with_canonical_www_authenticate(
    public_origin: str,
) -> None:
    """AC9: Unauthenticated /mcp returns 401 with WWW-Authenticate pointing to canonical metadata URL."""
    mw, _ = _make_middleware(public_origin=public_origin)
    rpc = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}).encode(
        "utf-8"
    )
    expected_header = (
        f'Bearer resource_metadata="{public_origin}/.well-known/oauth-protected-resource", '
        'scope="netrecon.execute netrecon.read"'
    )

    for auth_headers in (
        [],
        [(b"authorization", b"Bearer invalid.jwt.value")],
        [(b"authorization", b"Basic dXNlcjpwYXNz")],
    ):
        status, resp_hdrs, resp_body = asyncio.run(
            _send_asgi_request(
                mw,
                method="POST",
                path="/mcp",
                headers=[
                    (b"host", b"mcp.example.com"),
                    (b"content-type", b"application/json"),
                    (b"accept", b"application/json"),
                    *auth_headers,
                ],
                body=rpc,
            )
        )
        assert status == 401
        assert json.loads(resp_body) == {"error": "unauthorized"}
        assert _header_values(resp_hdrs, b"www-authenticate") == [expected_header]


def test_advertised_entra_server_and_scope_order() -> None:
    tid = "11111111-2222-3333-4444-555555555555"
    v2 = f"https://login.microsoftonline.com/{tid}/v2.0"
    v1 = f"https://sts.windows.net/{tid}/"
    server = f"https://login.microsoftonline.com/{tid}/oauth21/2026-08"
    cfg = make_oauth_config(
        issuers=f"{v2},{v1}", tenants=tid, scopes="netrecon.read,netrecon.execute",
        extra={"MCP_OAUTH_AUTHORIZATION_SERVERS": server},
    )
    priv, jwk = cached_rsa_keypair("key-1")
    mw = HttpSecurityMiddleware(_make_ok_app(), cfg, oauth_validator=make_oauth_validator(cfg, [jwk]))
    docs = []
    for path in BOTH_METADATA_PATHS:
        status, _, body = asyncio.run(_send_asgi_request(
            mw, path=path, headers=[(b"host", b"mcp.example.com")],
        ))
        assert status == 200
        docs.append(json.loads(body))
    assert docs[0] == docs[1] == {
        "resource": f"{PUBLIC_ORIGIN}/mcp", "authorization_servers": [server],
        "scopes_supported": ["netrecon.read", "netrecon.execute"],
        "bearer_methods_supported": ["header"],
    }
    status, headers, _ = asyncio.run(_send_asgi_request(
        mw, method="POST", path="/mcp", headers=[
            (b"host", b"mcp.example.com"), (b"content-type", b"application/json"),
        ],
    ))
    assert status == 401
    scopes = " ".join(docs[0]["scopes_supported"])
    assert _header_values(headers, b"www-authenticate") == [
        f'Bearer resource_metadata="{PUBLIC_ORIGIN}{METADATA_PATH_ROOT}", scope="{scopes}"'
    ]
    token = mint_jwt(priv, iss=v2, tid=tid, scp="netrecon.read")
    status, headers, _ = asyncio.run(_send_asgi_request(
        mw, method="POST", path="/mcp", headers=[
            (b"host", b"mcp.example.com"), (b"content-type", b"application/json"),
            (b"authorization", f"Bearer {token}".encode()),
        ],
    ))
    assert status == 403
    assert _header_values(headers, b"www-authenticate") == [
        (
            f'Bearer error="insufficient_scope", resource_metadata="{PUBLIC_ORIGIN}'
            f'{METADATA_PATH_ROOT}", scope="{scopes}"'
        )
    ]
