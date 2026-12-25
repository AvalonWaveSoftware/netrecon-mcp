"""Build k/l OAuth 2.0/OIDC RS256 validation, SSRF/DNS pinning, backoff, RFC 9728 metadata, no-anonymous, trusted proxy, and rate-limit tests.

Traceability matrix:
- T-OAuth-Config / SR-AUTH-01 / V-14, V-15, V-OAuth-01: Fail-closed OAuth & proxy configuration
- T-OAuth-Alg / SR-AUTH-02 / V-OAuth-02: RS256-only algorithm enforcement (reject alg=none, HS256)
- T-OAuth-Claims / SR-AUTH-03 / V-OAuth-03: Strict iss/aud/exp/nbf/kid/signature validation
- T-OAuth-KidThrottle / SR-DOS-01 / V-OAuth-04: Unknown-kid JWKS refresh cooldown throttling
- T-OAuth-FailClosed / SR-AUTH-04 / V-OAuth-05, V-OAuth-06: Discovery/JWKS outage fail-closed & static bearer independence
- T-OAuth-SizeCap / T-OAuth-DecompressionBomb / SR-DOS-02 / V-OAuth-07, V-OAuth-17 (QA-K-M2): Bounded raw reads & compressed encoding rejection
- T-OAuth-HeaderHardening / SR-AUTH-05 / V-OAuth-08: Malformed JWT, duplicate claims, forbidden headers, ID-token rejection
- T-OAuth-Scope / SR-AUTHZ-01 / V-OAuth-09: Exact scope/role authorization (403 insufficient_scope)
- T-OAuth-Tenant / T-OAuth-TenantRequired / SR-AUTHZ-02 / V-OAuth-10, V-OAuth-16 (NR-K-M3): Tenant binding for Entra and all issuers
- T-OAuth-Precedence / SR-AUTH-06 / V-OAuth-11: Static bearer precedence & uniform 401 responses
- T-NoAnon / T-Server-Auth / SR-AUTH-01 / V-05, V-15, V-16, V-22: Zero anonymous access across all MCP methods/tools/paths
- T-RFC9728 / SR-DISC-01 / V-OAuth-12: Canonical RFC 9728 metadata & isolated discovery rate bucket
- T-TrustedProxy / SR-NET-01 / V-OAuth-13: Strict right-to-left X-Forwarded-For parsing
- T-RateLimit / SR-DOS-03 / V-13, V-24: Per-identity & per-IP rate-limit isolation
- T-OAuth-SSRF / SR-SSRF-01 / V-OAuth-14 (NR-K-M1): Self-protection IP block & DNS pinning with hostname SNI
- T-OAuth-Backoff / SR-DOS-04 / V-OAuth-15 (NR-K-M2): Cold-start/expired-cache failure backoff cooldown & fetch deadline
- T-OAuth-Audit403 / SR-AUD-01 / V-OAuth-19 (NR-K-L1): 403 auth_forbidden verified principal audit attribution
- T-OAuth-TLSContext / SR-TLS-01 / V-OAuth-20 (QA-K-L2): ssl.create_default_context() honoring SSL_CERT_FILE/SSL_CERT_DIR
"""

from __future__ import annotations

import asyncio
import base64
import gzip
import hashlib
import hmac
import importlib
import importlib.util
import inspect
import json
import secrets
import socket
import ssl
import sys
import time
import types
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any

import httpcore
import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey

from netrecon_mcp import oauth as oauth_mod
from netrecon_mcp.config import Config, ConfigError, load_config
from netrecon_mcp.http_security import (
    HttpSecurityMiddleware,
    RequestContext,
    get_request_context,
)
from netrecon_mcp.oauth import (
    MAX_JWKS_BYTES,
    MAX_TOKEN_BYTES,
    AuthPrincipal,
    OAuthForbiddenError,
    OAuthUnauthorizedError,
    OAuthValidator,
    _PinnedAsyncHTTPTransport,
    _PinnedAsyncNetworkBackend,
)
from netrecon_mcp.schemas import TOOL_NAMES

ISSUER_GENERIC = "https://idp.example.com/realms/main"
ENTRA_TID = "11111111-2222-3333-4444-555555555555"
ENTRA_OTHER_TID = "99999999-8888-7777-6666-555555555555"
ISSUER_ENTRA_V2 = f"https://login.microsoftonline.com/{ENTRA_TID}/v2.0"
ISSUER_ENTRA_V1 = f"https://sts.windows.net/{ENTRA_TID}/"
AUDIENCE = "https://mcp.example.com/mcp"
PUBLIC_ORIGIN = "https://mcp.example.com"
REQUIRED_SCOPE = "netrecon.execute"


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_uint(value: int) -> str:
    length = (value.bit_length() + 7) // 8
    return _b64url(value.to_bytes(length, "big"))


def _generate_rsa_keypair(kid: str = "key-1") -> tuple[RSAPrivateKey, dict[str, Any]]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_nums = private_key.public_key().public_numbers()
    jwk = {
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "kid": kid,
        "n": _b64url_uint(pub_nums.n),
        "e": _b64url_uint(pub_nums.e),
    }
    return private_key, jwk


@pytest.fixture(scope="module")
def primary_keypair() -> tuple[RSAPrivateKey, dict[str, Any]]:
    return _generate_rsa_keypair("key-1")


@pytest.fixture(scope="module")
def secondary_keypair() -> tuple[RSAPrivateKey, dict[str, Any]]:
    return _generate_rsa_keypair("key-2")


def _mint_rs256_token(
    private_key: RSAPrivateKey,
    *,
    kid: str | None = "key-1",
    iss: str = ISSUER_GENERIC,
    aud: str | list[str] = AUDIENCE,
    sub: str | None = "user-123",
    oid: str | None = None,
    tid: str | None = None,
    azp: str | None = None,
    appid: str | None = None,
    scp: str | None = REQUIRED_SCOPE,
    scope: str | None = None,
    roles: list[str] | None = None,
    exp_offset: int = 300,
    nbf_offset: int = -10,
    extra_claims: dict[str, Any] | None = None,
    extra_headers: dict[str, Any] | None = None,
) -> str:
    now = int(time.time())
    payload: dict[str, Any] = {
        "iss": iss,
        "aud": aud,
        "exp": now + exp_offset,
        "nbf": now + nbf_offset,
        "iat": now,
    }
    if sub is not None:
        payload["sub"] = sub
    if oid is not None:
        payload["oid"] = oid
    if tid is not None:
        payload["tid"] = tid
    if azp is not None:
        payload["azp"] = azp
    if appid is not None:
        payload["appid"] = appid
    if scp is not None:
        payload["scp"] = scp
    if scope is not None:
        payload["scope"] = scope
    if roles is not None:
        payload["roles"] = roles
    if extra_claims:
        payload.update(extra_claims)

    headers: dict[str, Any] = {}
    if kid is not None:
        headers["kid"] = kid
    if extra_headers:
        headers.update(extra_headers)
    return jwt.encode(payload, private_key, algorithm="RS256", headers=headers)


def _make_oauth_config(
    *,
    issuers: str = ISSUER_GENERIC,
    audiences: str = AUDIENCE,
    scopes: str = REQUIRED_SCOPE,
    public_origin: str = PUBLIC_ORIGIN,
    tenants: str = "",
    clients: str = "",
    trusted_proxies: str = "",
    allowed_hosts: str = "127.0.0.1:8080,localhost:8080,mcp.example.com",
    token_file: str | None = None,
) -> Config:
    env: dict[str, str] = {
        "MCP_OAUTH_ISSUERS": issuers,
        "MCP_OAUTH_AUDIENCES": audiences,
        "MCP_OAUTH_REQUIRED_SCOPES": scopes,
        "MCP_PUBLIC_ORIGIN": public_origin,
        "MCP_ALLOWED_HOSTS": allowed_hosts,
    }
    if tenants:
        env["MCP_OAUTH_ALLOWED_TENANT_IDS"] = tenants
    if clients:
        env["MCP_OAUTH_ALLOWED_CLIENT_IDS"] = clients
    if trusted_proxies:
        env["MCP_TRUSTED_PROXIES"] = trusted_proxies
    if token_file is not None:
        env["MCP_TOKEN_FILE"] = token_file
    return load_config(env)


def _make_idp_transport(
    issuer: str,
    jwks_keys: list[dict[str, Any]],
    *,
    jwks_uri: str | None = None,
    meta_issuer: str | None = None,
    discovery_path_mode: str = "oidc",
    call_log: list[str] | None = None,
) -> httpx.MockTransport:
    resolved_jwks_uri = jwks_uri or f"{issuer.rstrip('/')}/jwks.json"
    resolved_meta_issuer = meta_issuer if meta_issuer is not None else issuer

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if call_log is not None:
            call_log.append(url)
        if url == f"{issuer.rstrip('/')}/.well-known/openid-configuration":
            if discovery_path_mode == "rfc8414":
                return httpx.Response(404)
            return httpx.Response(
                200,
                json={"issuer": resolved_meta_issuer, "jwks_uri": resolved_jwks_uri},
            )
        if "/.well-known/oauth-authorization-server" in url and discovery_path_mode == "rfc8414":
            return httpx.Response(
                200,
                json={"issuer": resolved_meta_issuer, "jwks_uri": resolved_jwks_uri},
            )
        if url == resolved_jwks_uri:
            return httpx.Response(200, json={"keys": jwks_keys})
        return httpx.Response(404)

    return httpx.MockTransport(handler)


class _ChunkedByteStream(httpx.AsyncByteStream):
    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = chunks

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for chunk in self._chunks:
            yield chunk

    async def aclose(self) -> None:
        return


async def _send_asgi_request(
    app: Any,
    *,
    method: str = "POST",
    path: str = "/mcp",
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


def _make_capture_app(captured_contexts: list[RequestContext | None] | None = None) -> Any:
    async def app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] == "lifespan":
            msg = await receive()
            if msg["type"] == "lifespan.startup":
                await send({"type": "lifespan.startup.complete"})
            return
        while True:
            event = await receive()
            if not event.get("more_body", False):
                break
        if captured_contexts is not None:
            captured_contexts.append(get_request_context())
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


def _mcp_headers(
    token: str | None = None,
    *,
    host: bytes = b"mcp.example.com",
    extra: list[tuple[bytes, bytes]] | None = None,
) -> list[tuple[bytes, bytes]]:
    hdrs: list[tuple[bytes, bytes]] = [
        (b"host", host),
        (b"content-type", b"application/json"),
        (b"accept", b"application/json"),
    ]
    if token is not None:
        hdrs.append((b"authorization", f"Bearer {token}".encode("ascii")))
    if extra:
        hdrs.extend(extra)
    return hdrs


def _rpc_body(method: str = "tools/list", params: dict[str, Any] | None = None) -> bytes:
    return json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}
    ).encode("utf-8")


# ---------------------------------------------------------------------------
# 1. Configuration fail-closed validation tests
# ---------------------------------------------------------------------------


def test_config_valid_oauth_and_entra_and_trusted_proxies() -> None:
    """T-OAuth-Config / SR-AUTH-01 / V-14, V-OAuth-01: Valid OAuth, Entra, and trusted proxy config loads cleanly."""
    cfg = _make_oauth_config(
        issuers=f"{ISSUER_GENERIC}, {ISSUER_ENTRA_V2}, {ISSUER_ENTRA_V1}",
        tenants=ENTRA_TID,
        clients="client-app-1",
        trusted_proxies="127.0.0.1, 10.0.0.0/8, fd00::/48",
    )
    assert cfg.oauth_enabled is True
    assert cfg.token_file is None
    assert cfg.public_origin == PUBLIC_ORIGIN
    assert cfg.oauth_allowed_tenant_ids == (ENTRA_TID,)
    assert cfg.oauth_allowed_client_ids == ("client-app-1",)
    assert len(cfg.trusted_proxies) == 3


def test_config_static_token_redacted_in_repr(ephemeral_token: str) -> None:
    """T-OAuth-Config / SR-AUTH-01 / V-15: Static token is redacted from Config repr."""
    cfg = Config(token_file=None, static_token=ephemeral_token)
    assert ephemeral_token not in repr(cfg)


@pytest.mark.parametrize(
    "bad_env",
    [
        # Neither static token nor OAuth configured
        {"MCP_TOKEN_FILE": ""},
        # Partial OAuth: issuers without audiences / scopes / public_origin
        {
            "MCP_OAUTH_ISSUERS": ISSUER_GENERIC,
            "MCP_OAUTH_REQUIRED_SCOPES": REQUIRED_SCOPE,
            "MCP_PUBLIC_ORIGIN": PUBLIC_ORIGIN,
        },
        {
            "MCP_OAUTH_ISSUERS": ISSUER_GENERIC,
            "MCP_OAUTH_AUDIENCES": AUDIENCE,
            "MCP_PUBLIC_ORIGIN": PUBLIC_ORIGIN,
        },
        {
            "MCP_OAUTH_ISSUERS": ISSUER_GENERIC,
            "MCP_OAUTH_AUDIENCES": AUDIENCE,
            "MCP_OAUTH_REQUIRED_SCOPES": REQUIRED_SCOPE,
        },
        # Partial OAuth: audiences/scopes/tenants/clients without issuers
        {"MCP_OAUTH_AUDIENCES": AUDIENCE},
        {"MCP_OAUTH_REQUIRED_SCOPES": REQUIRED_SCOPE},
        {"MCP_OAUTH_ALLOWED_TENANT_IDS": ENTRA_TID},
        {"MCP_OAUTH_ALLOWED_CLIENT_IDS": "client-1"},
        # Non-HTTPS issuer or public_origin
        {
            "MCP_OAUTH_ISSUERS": "http://idp.example.com/realms/main",
            "MCP_OAUTH_AUDIENCES": AUDIENCE,
            "MCP_OAUTH_REQUIRED_SCOPES": REQUIRED_SCOPE,
            "MCP_PUBLIC_ORIGIN": PUBLIC_ORIGIN,
        },
        {
            "MCP_OAUTH_ISSUERS": ISSUER_GENERIC,
            "MCP_OAUTH_AUDIENCES": AUDIENCE,
            "MCP_OAUTH_REQUIRED_SCOPES": REQUIRED_SCOPE,
            "MCP_PUBLIC_ORIGIN": "http://mcp.example.com",
        },
        # Issuer with query / fragment / userinfo / dot-segment
        {
            "MCP_OAUTH_ISSUERS": "https://idp.example.com/realms/main?x=1",
            "MCP_OAUTH_AUDIENCES": AUDIENCE,
            "MCP_OAUTH_REQUIRED_SCOPES": REQUIRED_SCOPE,
            "MCP_PUBLIC_ORIGIN": PUBLIC_ORIGIN,
        },
        {
            "MCP_OAUTH_ISSUERS": "https://idp.example.com/realms/main#frag",
            "MCP_OAUTH_AUDIENCES": AUDIENCE,
            "MCP_OAUTH_REQUIRED_SCOPES": REQUIRED_SCOPE,
            "MCP_PUBLIC_ORIGIN": PUBLIC_ORIGIN,
        },
        {
            "MCP_OAUTH_ISSUERS": "https://user:pass@idp.example.com/realms/main",
            "MCP_OAUTH_AUDIENCES": AUDIENCE,
            "MCP_OAUTH_REQUIRED_SCOPES": REQUIRED_SCOPE,
            "MCP_PUBLIC_ORIGIN": PUBLIC_ORIGIN,
        },
        {
            "MCP_OAUTH_ISSUERS": "https://idp.example.com/realms/../other",
            "MCP_OAUTH_AUDIENCES": AUDIENCE,
            "MCP_OAUTH_REQUIRED_SCOPES": REQUIRED_SCOPE,
            "MCP_PUBLIC_ORIGIN": PUBLIC_ORIGIN,
        },
        # Public origin with path / trailing slash / query / fragment / userinfo
        {
            "MCP_OAUTH_ISSUERS": ISSUER_GENERIC,
            "MCP_OAUTH_AUDIENCES": AUDIENCE,
            "MCP_OAUTH_REQUIRED_SCOPES": REQUIRED_SCOPE,
            "MCP_PUBLIC_ORIGIN": "https://mcp.example.com/mcp",
        },
        {
            "MCP_OAUTH_ISSUERS": ISSUER_GENERIC,
            "MCP_OAUTH_AUDIENCES": AUDIENCE,
            "MCP_OAUTH_REQUIRED_SCOPES": REQUIRED_SCOPE,
            "MCP_PUBLIC_ORIGIN": "https://mcp.example.com/",
        },
        {
            "MCP_OAUTH_ISSUERS": ISSUER_GENERIC,
            "MCP_OAUTH_AUDIENCES": AUDIENCE,
            "MCP_OAUTH_REQUIRED_SCOPES": REQUIRED_SCOPE,
            "MCP_PUBLIC_ORIGIN": "https://user@mcp.example.com",
        },
        # Entra issuer without allowed_tenant_ids, wrong tenant ID, or common/organizations
        {
            "MCP_OAUTH_ISSUERS": ISSUER_ENTRA_V2,
            "MCP_OAUTH_AUDIENCES": AUDIENCE,
            "MCP_OAUTH_REQUIRED_SCOPES": REQUIRED_SCOPE,
            "MCP_PUBLIC_ORIGIN": PUBLIC_ORIGIN,
        },
        {
            "MCP_OAUTH_ISSUERS": ISSUER_ENTRA_V1,
            "MCP_OAUTH_AUDIENCES": AUDIENCE,
            "MCP_OAUTH_REQUIRED_SCOPES": REQUIRED_SCOPE,
            "MCP_PUBLIC_ORIGIN": PUBLIC_ORIGIN,
            "MCP_OAUTH_ALLOWED_TENANT_IDS": ENTRA_OTHER_TID,
        },
        {
            "MCP_OAUTH_ISSUERS": "https://login.microsoftonline.com/common/v2.0",
            "MCP_OAUTH_AUDIENCES": AUDIENCE,
            "MCP_OAUTH_REQUIRED_SCOPES": REQUIRED_SCOPE,
            "MCP_PUBLIC_ORIGIN": PUBLIC_ORIGIN,
            "MCP_OAUTH_ALLOWED_TENANT_IDS": "common",
        },
        # Duplicate or empty entries
        {
            "MCP_OAUTH_ISSUERS": f"{ISSUER_GENERIC},{ISSUER_GENERIC}",
            "MCP_OAUTH_AUDIENCES": AUDIENCE,
            "MCP_OAUTH_REQUIRED_SCOPES": REQUIRED_SCOPE,
            "MCP_PUBLIC_ORIGIN": PUBLIC_ORIGIN,
        },
        {
            "MCP_OAUTH_ISSUERS": f"{ISSUER_GENERIC},",
            "MCP_OAUTH_AUDIENCES": AUDIENCE,
            "MCP_OAUTH_REQUIRED_SCOPES": REQUIRED_SCOPE,
            "MCP_PUBLIC_ORIGIN": PUBLIC_ORIGIN,
        },
        # Malformed trusted proxies
        {"MCP_TRUSTED_PROXIES": "not-an-ip"},
        {"MCP_TRUSTED_PROXIES": "10.0.0.1/24"},
        {"MCP_TRUSTED_PROXIES": "127.0.0.1,127.0.0.1/32"},
        {"MCP_TRUSTED_PROXIES": "fe80::1%eth0"},
    ],
)
def test_config_rejects_partial_ambiguous_or_malformed_oauth_and_proxy_settings(
    bad_env: dict[str, str],
) -> None:
    """T-OAuth-Config / SR-AUTH-01 / V-14, V-OAuth-01: Partial, ambiguous, or malformed OAuth/proxy settings fail closed."""
    with pytest.raises(ConfigError):
        load_config(bad_env)


def test_direct_config_and_middleware_fail_closed_with_no_auth() -> None:
    """T-NoAnon / SR-AUTH-01 / V-15, V-16: Direct Config and HttpSecurityMiddleware reject no-auth configurations."""
    with pytest.raises(ConfigError):
        Config(token_file=None, static_token=None)

    cfg = load_config({})
    with pytest.raises(ConfigError):
        HttpSecurityMiddleware(_make_capture_app(), cfg, None)


# ---------------------------------------------------------------------------
# 2. Required OAuth negative & positive suite (items 1..15)
# ---------------------------------------------------------------------------


def test_oauth_valid_rs256_token_and_rfc8414_fallback(
    primary_keypair: tuple[RSAPrivateKey, dict[str, Any]],
) -> None:
    """T-OAuth-Claims / SR-AUTH-03 / V-OAuth-03: Valid RS256 JWT succeeds with RFC 8414 discovery fallback and resets RequestContext."""
    priv, jwk = primary_keypair
    cfg = _make_oauth_config()
    transport = _make_idp_transport(ISSUER_GENERIC, [jwk], discovery_path_mode="rfc8414")
    validator = OAuthValidator(cfg, transport=transport)
    captured: list[RequestContext | None] = []
    mw = HttpSecurityMiddleware(_make_capture_app(captured), cfg, oauth_validator=validator)

    token = _mint_rs256_token(priv, oid="oid-42", azp="client-99", scope=REQUIRED_SCOPE, scp=None)
    status, _, _ = asyncio.run(
        _send_asgi_request(mw, headers=_mcp_headers(token), body=_rpc_body())
    )
    assert status == 200
    assert len(captured) == 1
    ctx = captured[0]
    assert ctx is not None
    assert ctx.principal.auth_mode == "oauth"
    assert ctx.principal.iss == ISSUER_GENERIC
    assert ctx.principal.sub == "user-123"
    assert ctx.principal.oid == "oid-42"
    assert ctx.principal.client_id == "client-99"
    assert REQUIRED_SCOPE in ctx.principal.scopes
    assert get_request_context() is None


def test_oauth_negative_alg_none_and_hs256_rejected_401(
    primary_keypair: tuple[RSAPrivateKey, dict[str, Any]],
) -> None:
    """T-OAuth-Alg / SR-AUTH-02 / V-OAuth-02: Negative cases 1 & 2: alg=none and alg=HS256 (including RS256->HS256 public-key confusion) -> 401."""
    priv, jwk = primary_keypair
    cfg = _make_oauth_config()
    validator = OAuthValidator(cfg, transport=_make_idp_transport(ISSUER_GENERIC, [jwk]))
    mw = HttpSecurityMiddleware(
        _make_capture_app(), cfg, oauth_validator=validator, failed_auth_per_min=50
    )

    now = int(time.time())
    payload = {
        "iss": ISSUER_GENERIC,
        "aud": AUDIENCE,
        "sub": "attacker",
        "scp": REQUIRED_SCOPE,
        "exp": now + 300,
        "nbf": now - 10,
    }
    # 1. alg=none
    alg_none_hdr = _b64url(json.dumps({"alg": "none", "kid": "key-1", "typ": "JWT"}).encode())
    payload_b64 = _b64url(json.dumps(payload).encode())
    alg_none_empty_sig = f"{alg_none_hdr}.{payload_b64}."
    alg_none_fake_sig = f"{alg_none_hdr}.{payload_b64}.{_b64url(b'fake')}"

    # 2. alg=HS256 signed with the RSA public key PEM
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    hs256_hdr = _b64url(json.dumps({"alg": "HS256", "kid": "key-1", "typ": "JWT"}).encode())
    signing_input = f"{hs256_hdr}.{payload_b64}".encode("ascii")
    hs256_sig = _b64url(hmac.new(pub_pem, signing_input, hashlib.sha256).digest())
    hs256_tok = f"{hs256_hdr}.{payload_b64}.{hs256_sig}"

    for bad_tok in (alg_none_empty_sig, alg_none_fake_sig, hs256_tok):
        status, resp_hdrs, resp_body = asyncio.run(
            _send_asgi_request(mw, headers=_mcp_headers(bad_tok), body=_rpc_body())
        )
        assert status == 401
        assert json.loads(resp_body) == {"error": "unauthorized"}
        www_auth = _header_values(resp_hdrs, b"www-authenticate")
        assert www_auth == [
            f'Bearer resource_metadata="{PUBLIC_ORIGIN}/.well-known/oauth-protected-resource"'
        ]


def test_oauth_negative_wrong_iss_aud_exp_nbf_missing_kid_bad_sig(
    primary_keypair: tuple[RSAPrivateKey, dict[str, Any]],
    secondary_keypair: tuple[RSAPrivateKey, dict[str, Any]],
) -> None:
    """T-OAuth-Claims / SR-AUTH-03 / V-OAuth-03: Negative cases 3, 4, 5, 6, 7, 9: wrong iss/aud, expired exp, future nbf, missing kid, bad sig -> 401."""
    priv1, jwk1 = primary_keypair
    priv2, _jwk2 = secondary_keypair
    cfg = _make_oauth_config()
    fetch_calls: list[str] = []
    validator = OAuthValidator(
        cfg, transport=_make_idp_transport(ISSUER_GENERIC, [jwk1], call_log=fetch_calls)
    )
    mw = HttpSecurityMiddleware(
        _make_capture_app(), cfg, oauth_validator=validator, failed_auth_per_min=50
    )

    # 3. Wrong iss (must NOT trigger any outbound fetch to attacker issuer!)
    wrong_iss = _mint_rs256_token(priv1, iss="https://evil.attacker.example")
    status, _, body = asyncio.run(
        _send_asgi_request(mw, headers=_mcp_headers(wrong_iss), body=_rpc_body())
    )
    assert status == 401
    assert json.loads(body) == {"error": "unauthorized"}
    assert fetch_calls == []

    # 4. Wrong aud
    wrong_aud = _mint_rs256_token(priv1, aud="https://other-api.example.com")
    # 5. Expired exp (>60s past)
    expired = _mint_rs256_token(priv1, exp_offset=-120)
    # 6. Future nbf (>60s future)
    immature = _mint_rs256_token(priv1, nbf_offset=120)
    # 7. Missing kid
    missing_kid = _mint_rs256_token(priv1, kid=None)
    # 9. Bad signature (signed by priv2 while claiming key-1)
    bad_sig = _mint_rs256_token(priv2, kid="key-1")

    for bad_tok in (wrong_aud, expired, immature, missing_kid, bad_sig):
        status, _, resp_body = asyncio.run(
            _send_asgi_request(mw, headers=_mcp_headers(bad_tok), body=_rpc_body())
        )
        assert status == 401
        assert json.loads(resp_body) == {"error": "unauthorized"}

    # Verify leeway boundaries (within 60s) succeed
    within_leeway = _mint_rs256_token(priv1, exp_offset=-30, nbf_offset=30)
    status_ok, _, _ = asyncio.run(
        _send_asgi_request(mw, headers=_mcp_headers(within_leeway), body=_rpc_body())
    )
    assert status_ok == 200


def test_oauth_negative_unknown_kid_rejected_and_refresh_rate_limited(
    primary_keypair: tuple[RSAPrivateKey, dict[str, Any]],
    secondary_keypair: tuple[RSAPrivateKey, dict[str, Any]],
) -> None:
    """T-OAuth-KidThrottle / SR-DOS-01 / V-OAuth-04: Negative case 8: unknown kid -> 401 and unknown-kid JWKS refresh throttled per issuer."""
    priv1, jwk1 = primary_keypair
    priv2, jwk2 = secondary_keypair
    cfg = _make_oauth_config()
    now_box = [1000.0]
    jwks_fetches = [0]
    published_keys = [jwk1]

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url.endswith("/.well-known/openid-configuration"):
            return httpx.Response(
                200,
                json={"issuer": ISSUER_GENERIC, "jwks_uri": f"{ISSUER_GENERIC}/jwks.json"},
            )
        if url == f"{ISSUER_GENERIC}/jwks.json":
            jwks_fetches[0] += 1
            return httpx.Response(200, json={"keys": list(published_keys)})
        return httpx.Response(404)

    validator = OAuthValidator(
        cfg,
        transport=httpx.MockTransport(handler),
        jwks_ttl_s=300.0,
        unknown_kid_cooldown_s=30.0,
        clock=lambda: now_box[0],
    )
    mw = HttpSecurityMiddleware(
        _make_capture_app(), cfg, oauth_validator=validator, failed_auth_per_min=50
    )

    # Warm cache with valid key-1
    tok1 = _mint_rs256_token(priv1, kid="key-1")
    st, _, _ = asyncio.run(_send_asgi_request(mw, headers=_mcp_headers(tok1), body=_rpc_body()))
    assert st == 200
    assert jwks_fetches[0] == 1

    # Flood 5 requests with unknown kids within cooldown window: at most 1 refresh allowed!
    for idx in range(5):
        unknown_tok = _mint_rs256_token(priv2, kid=f"unknown-{idx}")
        st, _, body = asyncio.run(
            _send_asgi_request(mw, headers=_mcp_headers(unknown_tok), body=_rpc_body())
        )
        assert st == 401
        assert json.loads(body) == {"error": "unauthorized"}
    assert jwks_fetches[0] == 2

    # Advance clock past 30s cooldown and rotate key-2 into JWKS -> refresh succeeds!
    published_keys.append(jwk2)
    now_box[0] += 31.0
    tok2 = _mint_rs256_token(priv2, kid="key-2")
    st2, _, _ = asyncio.run(_send_asgi_request(mw, headers=_mcp_headers(tok2), body=_rpc_body()))
    assert st2 == 200
    assert jwks_fetches[0] == 3


@pytest.mark.parametrize(
    "failure_mode",
    [
        "network_error",
        "http_500",
        "invalid_json",
        "non_https_jwks_uri",
        "issuer_mismatch",
        "redirect_302",
        "too_many_keys",
    ],
)
def test_oauth_jwks_fetch_failures_fail_closed_while_static_bearer_still_works(
    primary_keypair: tuple[RSAPrivateKey, dict[str, Any]],
    ephemeral_token: str,
    failure_mode: str,
) -> None:
    """T-OAuth-FailClosed / SR-AUTH-04 / V-OAuth-05: Negative case 10: JWKS/discovery failures fail closed (401) while static Bearer still succeeds (200)."""
    priv, jwk = primary_keypair
    cfg = _make_oauth_config()
    digest = hashlib.sha256(ephemeral_token.encode("ascii")).digest()

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if failure_mode == "network_error":
            raise httpx.ConnectError("upstream down", request=request)
        if failure_mode == "http_500":
            return httpx.Response(500, text="internal error")
        if failure_mode == "invalid_json":
            return httpx.Response(200, content=b"{not-json")
        if failure_mode == "redirect_302":
            return httpx.Response(302, headers={"location": "https://evil.example/jwks.json"})
        if url.endswith("/.well-known/openid-configuration"):
            if failure_mode == "non_https_jwks_uri":
                return httpx.Response(
                    200,
                    json={"issuer": ISSUER_GENERIC, "jwks_uri": "http://idp.example.com/jwks.json"},
                )
            if failure_mode == "issuer_mismatch":
                return httpx.Response(
                    200,
                    json={
                        "issuer": "https://different.example.com",
                        "jwks_uri": f"{ISSUER_GENERIC}/jwks.json",
                    },
                )
            return httpx.Response(
                200,
                json={"issuer": ISSUER_GENERIC, "jwks_uri": f"{ISSUER_GENERIC}/jwks.json"},
            )
        if failure_mode == "too_many_keys":
            many = [dict(jwk, kid=f"k-{i}") for i in range(65)]
            return httpx.Response(200, json={"keys": many})
        return httpx.Response(404)

    validator = OAuthValidator(cfg, transport=httpx.MockTransport(handler))
    mw = HttpSecurityMiddleware(
        _make_capture_app(), cfg, digest, oauth_validator=validator, failed_auth_per_min=50
    )

    oauth_tok = _mint_rs256_token(priv)
    st_oauth, _, body_oauth = asyncio.run(
        _send_asgi_request(mw, headers=_mcp_headers(oauth_tok), body=_rpc_body())
    )
    assert st_oauth == 401
    assert json.loads(body_oauth) == {"error": "unauthorized"}

    # Static Bearer MUST still work cleanly during OIDC/JWKS outage!
    st_static, _, _ = asyncio.run(
        _send_asgi_request(mw, headers=_mcp_headers(ephemeral_token), body=_rpc_body())
    )
    assert st_static == 200


def test_oauth_expired_jwks_cache_fails_closed_on_outage(
    primary_keypair: tuple[RSAPrivateKey, dict[str, Any]],
) -> None:
    """T-OAuth-ExpiredCache / SR-AUTH-04 / V-OAuth-06: Expired JWKS cache must NOT be extended on outage; fails closed 401."""
    priv, jwk = primary_keypair
    cfg = _make_oauth_config()
    now_box = [100.0]
    outage = [False]

    def handler(request: httpx.Request) -> httpx.Response:
        if outage[0]:
            raise httpx.ConnectError("outage", request=request)
        if str(request.url).endswith("/.well-known/openid-configuration"):
            return httpx.Response(
                200,
                json={"issuer": ISSUER_GENERIC, "jwks_uri": f"{ISSUER_GENERIC}/jwks.json"},
            )
        return httpx.Response(200, json={"keys": [jwk]})

    validator = OAuthValidator(
        cfg,
        transport=httpx.MockTransport(handler),
        jwks_ttl_s=60.0,
        clock=lambda: now_box[0],
    )
    tok = _mint_rs256_token(priv)
    principal = asyncio.run(validator.validate_token(tok))
    assert principal.sub == "user-123"

    # Outage begins and TTL expires -> MUST fail closed!
    outage[0] = True
    now_box[0] += 61.0
    with pytest.raises(OAuthUnauthorizedError):
        asyncio.run(validator.validate_token(tok))


@pytest.mark.parametrize("with_content_length", [True, False])
def test_oauth_negative_jwks_oversize_response_rejected_401(
    primary_keypair: tuple[RSAPrivateKey, dict[str, Any]],
    with_content_length: bool,
) -> None:
    """T-OAuth-SizeCap / SR-DOS-02 / V-OAuth-07: Negative case 11: JWKS response > 256 KiB rejected fail-closed (401) via Content-Length or streaming."""
    priv, jwk = primary_keypair
    cfg = _make_oauth_config()
    oversize_payload = b'{"keys":[' + json.dumps(jwk).encode() + b'],"pad":"' + (b"A" * (MAX_JWKS_BYTES + 1024)) + b'"}'

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url).endswith("/.well-known/openid-configuration"):
            return httpx.Response(
                200,
                json={"issuer": ISSUER_GENERIC, "jwks_uri": f"{ISSUER_GENERIC}/jwks.json"},
            )
        if with_content_length:
            return httpx.Response(
                200,
                content=oversize_payload,
                headers={"content-length": str(len(oversize_payload))},
            )
        chunks = [
            oversize_payload[i : i + 32768] for i in range(0, len(oversize_payload), 32768)
        ]
        return httpx.Response(200, stream=_ChunkedByteStream(chunks))

    validator = OAuthValidator(cfg, transport=httpx.MockTransport(handler))
    mw = HttpSecurityMiddleware(_make_capture_app(), cfg, oauth_validator=validator)
    tok = _mint_rs256_token(priv)
    st, _, body = asyncio.run(_send_asgi_request(mw, headers=_mcp_headers(tok), body=_rpc_body()))
    assert st == 401
    assert json.loads(body) == {"error": "unauthorized"}


def test_oauth_negative_malformed_duplicate_claims_and_forbidden_headers(
    primary_keypair: tuple[RSAPrivateKey, dict[str, Any]],
) -> None:
    """T-OAuth-HeaderHardening / SR-AUTH-05 / V-OAuth-08: Negative case 12: garbage, wrong segments, >8 KiB token, duplicate JSON claims, jku/x5u/jwk/x5c, ID tokens -> 401."""
    priv, jwk = primary_keypair
    cfg = _make_oauth_config()
    validator = OAuthValidator(cfg, transport=_make_idp_transport(ISSUER_GENERIC, [jwk]))
    mw = HttpSecurityMiddleware(
        _make_capture_app(),
        cfg,
        oauth_validator=validator,
        failed_auth_per_min=50,
        max_header_bytes=32768,
    )

    now = int(time.time())
    # Duplicate claims in raw JWT payload signed with valid RS256 key!
    dup_hdr_b64 = _b64url(json.dumps({"alg": "RS256", "kid": "key-1", "typ": "JWT"}).encode())
    dup_payload_raw = (
        f'{{"iss":"{ISSUER_GENERIC}","iss":"https://evil.example",'
        f'"aud":"{AUDIENCE}","sub":"u1","scp":"{REQUIRED_SCOPE}",'
        f'"exp":{now + 300},"nbf":{now - 10}}}'
    ).encode("ascii")
    dup_payload_b64 = _b64url(dup_payload_raw)
    signing_input = f"{dup_hdr_b64}.{dup_payload_b64}".encode("ascii")
    dup_sig_b64 = _b64url(priv.sign(signing_input, padding.PKCS1v15(), hashes.SHA256()))
    dup_claim_token = f"{dup_hdr_b64}.{dup_payload_b64}.{dup_sig_b64}"

    # Huge > 8 KiB token
    huge_tok = _mint_rs256_token(priv, extra_claims={"pad": "X" * (MAX_TOKEN_BYTES + 256)})
    assert len(huge_tok) > MAX_TOKEN_BYTES

    bad_tokens = [
        "not-a-jwt-at-all",
        "only.two",
        "a.b.c.d",
        huge_tok,
        dup_claim_token,
        _mint_rs256_token(priv, extra_headers={"jku": "https://evil.example/jwks.json"}),
        _mint_rs256_token(priv, extra_headers={"x5u": "https://evil.example/cert.pem"}),
        _mint_rs256_token(priv, extra_headers={"jwk": jwk}),
        _mint_rs256_token(priv, extra_headers={"x5c": ["MIIB..."]}),
        _mint_rs256_token(priv, extra_claims={"at_hash": "abc123"}),
        _mint_rs256_token(priv, extra_headers={"typ": "id+jwt"}),
        _mint_rs256_token(priv, sub=None),
    ]

    for bad_tok in bad_tokens:
        st, _, body = asyncio.run(
            _send_asgi_request(mw, headers=_mcp_headers(bad_tok), body=_rpc_body())
        )
        assert st == 401
        assert json.loads(body) == {"error": "unauthorized"}


def test_oauth_negative_missing_scope_returns_403_insufficient_scope(
    primary_keypair: tuple[RSAPrivateKey, dict[str, Any]],
) -> None:
    """T-OAuth-Scope / SR-AUTHZ-01 / V-OAuth-09: Negative case 13: valid RS256 token lacking required scope/role -> 403 + insufficient_scope WWW-Authenticate."""
    priv, jwk = primary_keypair
    cfg = _make_oauth_config(scopes="netrecon.execute,netrecon.read")
    validator = OAuthValidator(cfg, transport=_make_idp_transport(ISSUER_GENERIC, [jwk]))
    mw = HttpSecurityMiddleware(_make_capture_app(), cfg, oauth_validator=validator)

    insufficient_tokens = [
        _mint_rs256_token(priv, scp="netrecon.read"),  # missing netrecon.execute
        _mint_rs256_token(priv, scp="netrecon.execute.extra netrecon.read"),  # substring trap
        _mint_rs256_token(
            priv,
            scp=None,
            extra_claims={"name": "netrecon.execute", "email": "netrecon.read@example.com"},
        ),  # mutable claim trap
    ]

    for tok in insufficient_tokens:
        with pytest.raises(OAuthForbiddenError) as exc_info:
            asyncio.run(validator.validate_token(tok))
        assert exc_info.value.code == "insufficient_scope"

        st, resp_hdrs, resp_body = asyncio.run(
            _send_asgi_request(mw, headers=_mcp_headers(tok), body=_rpc_body())
        )
        assert st == 403
        assert json.loads(resp_body) == {"error": "forbidden"}
        assert _header_values(resp_hdrs, b"www-authenticate") == [
            (
                f'Bearer error="insufficient_scope", '
                f'resource_metadata="{PUBLIC_ORIGIN}/.well-known/oauth-protected-resource"'
            )
        ]

    # Exact membership across scp + roles succeeds
    ok_tok = _mint_rs256_token(priv, scp="netrecon.read", roles=["netrecon.execute"])
    st_ok, _, _ = asyncio.run(
        _send_asgi_request(mw, headers=_mcp_headers(ok_tok), body=_rpc_body())
    )
    assert st_ok == 200


def test_oauth_entra_tenant_binding_and_allowed_client_ids(
    primary_keypair: tuple[RSAPrivateKey, dict[str, Any]],
) -> None:
    """T-OAuth-Tenant / SR-AUTHZ-02 / V-OAuth-10: Negative case 14: Entra wrong/missing tid -> 401; allowed_client_ids mismatch -> 403."""
    priv, jwk = primary_keypair
    cfg = _make_oauth_config(
        issuers=ISSUER_ENTRA_V2,
        tenants=f"{ENTRA_TID},{ENTRA_OTHER_TID}",
        clients="allowed-client-id",
    )
    validator = OAuthValidator(cfg, transport=_make_idp_transport(ISSUER_ENTRA_V2, [jwk]))
    mw = HttpSecurityMiddleware(
        _make_capture_app(), cfg, oauth_validator=validator, failed_auth_per_min=50
    )

    # Missing tid -> 401
    tok_no_tid = _mint_rs256_token(priv, iss=ISSUER_ENTRA_V2, tid=None, azp="allowed-client-id")
    st, _, _ = asyncio.run(
        _send_asgi_request(mw, headers=_mcp_headers(tok_no_tid), body=_rpc_body())
    )
    assert st == 401

    # Wrong tid (even if present in allowed_tenant_ids, must match issuer URL tenant!) -> 401
    tok_wrong_tid = _mint_rs256_token(
        priv, iss=ISSUER_ENTRA_V2, tid=ENTRA_OTHER_TID, azp="allowed-client-id"
    )
    st, _, _ = asyncio.run(
        _send_asgi_request(mw, headers=_mcp_headers(tok_wrong_tid), body=_rpc_body())
    )
    assert st == 401

    # Valid tid but unauthorized client_id -> 403
    tok_bad_client = _mint_rs256_token(priv, iss=ISSUER_ENTRA_V2, tid=ENTRA_TID, azp="other-client")
    st, _, body = asyncio.run(
        _send_asgi_request(mw, headers=_mcp_headers(tok_bad_client), body=_rpc_body())
    )
    assert st == 403
    assert json.loads(body) == {"error": "forbidden"}

    # Valid tid + missing client_id -> 403
    tok_no_client = _mint_rs256_token(priv, iss=ISSUER_ENTRA_V2, tid=ENTRA_TID)
    st, _, _ = asyncio.run(
        _send_asgi_request(mw, headers=_mcp_headers(tok_no_client), body=_rpc_body())
    )
    assert st == 403

    # Valid tid + matching appid -> 200
    tok_ok = _mint_rs256_token(priv, iss=ISSUER_ENTRA_V2, tid=ENTRA_TID, appid="allowed-client-id")
    st, _, _ = asyncio.run(_send_asgi_request(mw, headers=_mcp_headers(tok_ok), body=_rpc_body()))
    assert st == 200


def test_static_bearer_wins_even_when_jwt_shaped_and_uniform_401(
    primary_keypair: tuple[RSAPrivateKey, dict[str, Any]],
) -> None:
    """T-OAuth-Precedence / SR-AUTH-06 / V-OAuth-11: Negative case 15: JWT-shaped static Bearer matches first without OAuth; invalid creds get uniform 401."""
    priv, jwk = primary_keypair
    hdr_part = _b64url(b'{"alg":"none"}')
    pay_part = _b64url(b'{"sub":"static-operator"}')
    jwt_shaped_static = f"{hdr_part}.{pay_part}.{secrets.token_urlsafe(24)}"
    cfg = _make_oauth_config()
    digest = hashlib.sha256(jwt_shaped_static.encode("ascii")).digest()
    fetch_calls: list[str] = []
    validator = OAuthValidator(
        cfg, transport=_make_idp_transport(ISSUER_GENERIC, [jwk], call_log=fetch_calls)
    )
    captured: list[RequestContext | None] = []
    mw = HttpSecurityMiddleware(
        _make_capture_app(captured),
        cfg,
        digest,
        oauth_validator=validator,
        failed_auth_per_min=50,
    )

    st, _, _ = asyncio.run(
        _send_asgi_request(mw, headers=_mcp_headers(jwt_shaped_static), body=_rpc_body())
    )
    assert st == 200
    assert fetch_calls == []
    assert captured[0] is not None
    assert captured[0].principal == AuthPrincipal(auth_mode="bearer")

    # Uniform 401 body across distinct failure causes
    bad_creds = [
        None,
        "wrong-static-token",
        _mint_rs256_token(priv, iss="https://wrong.example"),
        _mint_rs256_token(priv, exp_offset=-120),
    ]
    bodies: list[bytes] = []
    for cred in bad_creds:
        status, _, resp_body = asyncio.run(
            _send_asgi_request(mw, headers=_mcp_headers(cred), body=_rpc_body())
        )
        assert status == 401
        bodies.append(resp_body)
    assert len(set(bodies)) == 1
    assert json.loads(bodies[0]) == {"error": "unauthorized"}


# ---------------------------------------------------------------------------
# 3. Required no-anonymous suite
# ---------------------------------------------------------------------------


def test_no_anonymous_access_across_all_mcp_methods_tools_and_unknown_paths(
    ephemeral_token: str,
) -> None:
    """T-NoAnon / SR-AUTH-01 / V-05, V-15, V-16, V-22: Every MCP method, all 6 tools, GET/DELETE /mcp, and unknown paths reject invalid/missing auth with 401."""
    cfg = load_config({"MCP_ALLOWED_HOSTS": "127.0.0.1:8080,localhost:8080"})
    digest = hashlib.sha256(ephemeral_token.encode("ascii")).digest()
    reached_downstream = [0]

    async def spy_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        reached_downstream[0] += 1
        await _make_capture_app()(scope, receive, send)

    mw = HttpSecurityMiddleware(spy_app, cfg, digest, failed_auth_per_min=500, global_rate_per_min=500)

    bad_auth_variants: list[list[tuple[bytes, bytes]]] = [
        [],  # missing
        [(b"authorization", b"")],  # empty
        [(b"authorization", b"   ")],  # whitespace only
        [(b"authorization", b"Bearer   ")],  # bearer + whitespace
        [
            (b"authorization", f"Bearer {ephemeral_token}".encode("ascii")),
            (b"authorization", f"Bearer {ephemeral_token}".encode("ascii")),
        ],  # duplicate
        [(b"authorization", f"Basic {ephemeral_token}".encode("ascii"))],  # non-Bearer
    ]

    targets: list[tuple[str, str, bytes]] = [
        ("POST", "/mcp", _rpc_body("initialize", {"protocolVersion": "2025-03-26"})),
        ("POST", "/mcp", _rpc_body("tools/list")),
        *[
            ("POST", "/mcp", _rpc_body("tools/call", {"name": tool_name, "arguments": {}}))
            for tool_name in TOOL_NAMES
        ],
        ("GET", "/mcp", b""),
        ("DELETE", "/mcp", b""),
        ("GET", "/", b""),
        ("GET", "/health", b""),
        ("GET", "/sse", b""),
        ("POST", "/mcp/extra", _rpc_body()),
    ]
    assert len(TOOL_NAMES) == 6

    for method, path, body in targets:
        for auth_hdrs in bad_auth_variants:
            hdrs: list[tuple[bytes, bytes]] = [
                (b"host", b"127.0.0.1:8080"),
                (b"content-type", b"application/json"),
                *auth_hdrs,
            ]
            st, _, resp_body = asyncio.run(
                _send_asgi_request(mw, method=method, path=path, headers=hdrs, body=body)
            )
            assert st == 401, f"Expected 401 for {method} {path} auth={auth_hdrs}, got {st}"
            assert json.loads(resp_body) == {"error": "unauthorized"}

    assert reached_downstream[0] == 0


def test_server_create_http_app_fails_closed_without_auth_and_enforces_scope_principal(
    monkeypatch: pytest.MonkeyPatch,
    primary_keypair: tuple[RSAPrivateKey, dict[str, Any]],
) -> None:
    """T-Server-Auth / SR-AUTH-01 / V-15, V-16: server.create_http_app rejects missing auth config and propagates RequestContext."""
    priv, jwk = primary_keypair
    if importlib.util.find_spec("mcp") is None:
        mcp_mod = types.ModuleType("mcp")
        mcp_server_mod = types.ModuleType("mcp.server")
        mcp_lowlevel_mod = types.ModuleType("mcp.server.lowlevel")
        mcp_stdio_mod = types.ModuleType("mcp.server.stdio")
        mcp_http_mgr_mod = types.ModuleType("mcp.server.streamable_http_manager")
        mcp_security_mod = types.ModuleType("mcp.server.transport_security")
        mcp_types_mod = types.ModuleType("mcp.types")

        class FakeServer:
            def __init__(self, name: str) -> None:
                self.name = name

            def list_tools(self) -> Any:
                return lambda fn: fn

            def call_tool(self, *, validate_input: bool = True) -> Any:
                return lambda fn: fn

        @dataclass
        class FakeSettings:
            enable_dns_rebinding_protection: bool = True
            allowed_hosts: list[str] | None = None
            allowed_origins: list[str] | None = None

        class FakeMgr:
            def __init__(self, **kwargs: Any) -> None:
                self.seen_ctx: RequestContext | None = None

            @asynccontextmanager
            async def run(self) -> Any:
                yield

            async def handle_request(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
                self.seen_ctx = get_request_context()
                body = b'{"jsonrpc":"2.0","id":1,"result":{}}'
                await send(
                    {
                        "type": "http.response.start",
                        "status": 200,
                        "headers": [(b"content-type", b"application/json")],
                    }
                )
                await send({"type": "http.response.body", "body": body})

        mcp_lowlevel_mod.Server = FakeServer  # type: ignore[attr-defined]
        mcp_stdio_mod.stdio_server = lambda: None  # type: ignore[attr-defined]
        mcp_http_mgr_mod.StreamableHTTPSessionManager = FakeMgr  # type: ignore[attr-defined]
        mcp_security_mod.TransportSecuritySettings = FakeSettings  # type: ignore[attr-defined]
        mcp_types_mod.Tool = object  # type: ignore[attr-defined]
        mcp_types_mod.TextContent = object  # type: ignore[attr-defined]
        mcp_types_mod.CallToolResult = object  # type: ignore[attr-defined]
        for mod_name, mod in (
            ("mcp", mcp_mod),
            ("mcp.server", mcp_server_mod),
            ("mcp.server.lowlevel", mcp_lowlevel_mod),
            ("mcp.server.stdio", mcp_stdio_mod),
            ("mcp.server.streamable_http_manager", mcp_http_mgr_mod),
            ("mcp.server.transport_security", mcp_security_mod),
            ("mcp.types", mcp_types_mod),
        ):
            monkeypatch.setitem(sys.modules, mod_name, mod)
        # Record an absent entry too, so the fake-backed import is removed at teardown.
        monkeypatch.setitem(sys.modules, "netrecon_mcp.server", sys.modules.get("netrecon_mcp.server"))
        monkeypatch.delitem(sys.modules, "netrecon_mcp.server", raising=False)

    server_mod = importlib.import_module("netrecon_mcp.server")

    # Fails closed when neither token_digest/static_token nor OAuth is configured
    with pytest.raises(ConfigError):
        server_mod.create_http_app(load_config({}), None)

    # OAuth-only app works without token_digest and denies direct unauthenticated inner calls
    oauth_cfg = _make_oauth_config()
    validator = OAuthValidator(oauth_cfg, transport=_make_idp_transport(ISSUER_GENERIC, [jwk]))
    seen_contexts: list[RequestContext | None] = []
    orig_mgr_cls = server_mod.StreamableHTTPSessionManager

    class _SpyMgr:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            self._inner = orig_mgr_cls(*args, **kwargs)

        def run(self) -> Any:
            return self._inner.run()

        async def handle_request(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
            seen_contexts.append(get_request_context())
            payload = b'{"jsonrpc":"2.0","id":1,"result":{"ok":true}}'
            await send(
                {
                    "type": "http.response.start",
                    "status": 200,
                    "headers": [(b"content-type", b"application/json")],
                }
            )
            await send({"type": "http.response.body", "body": payload})

    monkeypatch.setattr(server_mod, "StreamableHTTPSessionManager", _SpyMgr)
    mw = server_mod.create_http_app(oauth_cfg, None, oauth_validator=validator)
    assert mw.token_digest is None

    # Direct bypass of inner app without netrecon_auth fails closed with 401
    st_bypass, _, body_bypass = asyncio.run(
        _send_asgi_request(mw.app, headers=_mcp_headers(), body=_rpc_body())
    )
    assert st_bypass == 401
    assert json.loads(body_bypass) == {"error": "unauthorized"}

    # Authenticated OAuth request reaches manager with populated RequestContext and resets after
    ok_token = _mint_rs256_token(priv, sub="srv-user", oid="srv-oid")
    st_ok, _, _ = asyncio.run(
        _send_asgi_request(mw, headers=_mcp_headers(ok_token), body=_rpc_body())
    )
    assert st_ok == 200
    assert len(seen_contexts) == 1
    assert seen_contexts[0] is not None
    assert seen_contexts[0].principal.auth_mode == "oauth"
    assert seen_contexts[0].principal.sub == "srv-user"
    assert seen_contexts[0].principal.oid == "srv-oid"
    assert seen_contexts[0].client_ip == "127.0.0.1"
    assert get_request_context() is None


# ---------------------------------------------------------------------------
# 4. Required RFC 9728 metadata tests
# ---------------------------------------------------------------------------


def test_rfc9728_metadata_canonical_json_method_enforcement_and_isolation(
    ephemeral_token: str,
) -> None:
    """T-RFC9728 / SR-DISC-01 / V-OAuth-12: GET /.well-known/oauth-protected-resource returns canonical config JSON, immune to spoofed headers, isolated rate limit."""
    cfg = _make_oauth_config(
        issuers=ISSUER_GENERIC,
        scopes="netrecon.execute,netrecon.read",
        public_origin=PUBLIC_ORIGIN,
        allowed_hosts="127.0.0.1:8080,localhost:8080,mcp.example.com",
    )
    digest = hashlib.sha256(ephemeral_token.encode("ascii")).digest()
    mw = HttpSecurityMiddleware(
        _make_capture_app(),
        cfg,
        digest,
        discovery_rate_per_min=3,
        global_rate_per_min=10,
    )

    # Immune to allowed-but-different Host + spoofed X-Forwarded-Host / X-Forwarded-Proto
    spoof_hdrs = [
        (b"host", b"localhost:8080"),
        (b"x-forwarded-host", b"evil.attacker.example"),
        (b"x-forwarded-proto", b"http"),
    ]
    st, resp_hdrs, resp_body = asyncio.run(
        _send_asgi_request(
            mw,
            method="GET",
            path="/.well-known/oauth-protected-resource",
            headers=spoof_hdrs,
        )
    )
    assert st == 200
    assert json.loads(resp_body) == {
        "resource": f"{PUBLIC_ORIGIN}/mcp",
        "authorization_servers": [ISSUER_GENERIC],
        "scopes_supported": ["netrecon.execute", "netrecon.read"],
        "bearer_methods_supported": ["header"],
    }
    assert _header_values(resp_hdrs, b"cache-control") == ["no-store"]

    # Unlisted spoofed Host -> 403
    st_bad_host, _, _ = asyncio.run(
        _send_asgi_request(
            mw,
            method="GET",
            path="/.well-known/oauth-protected-resource",
            headers=[(b"host", b"evil.attacker.example")],
        )
    )
    assert st_bad_host == 403

    # Non-GET methods -> 405 + Allow: GET
    for bad_method in ("POST", "PUT", "DELETE"):
        st_m, hdrs_m, _ = asyncio.run(
            _send_asgi_request(
                mw,
                method=bad_method,
                path="/.well-known/oauth-protected-resource",
                headers=[(b"host", b"mcp.example.com")],
                client=("198.51.100.50", 40000),
            )
        )
        assert st_m == 405
        assert _header_values(hdrs_m, b"allow") == ["GET"]

    # Exhaust discovery bucket for client 127.0.0.1 (already used 1 of 3 above)
    for _ in range(2):
        st_d, _, _ = asyncio.run(
            _send_asgi_request(
                mw,
                method="GET",
                path="/.well-known/oauth-protected-resource",
                headers=[(b"host", b"mcp.example.com")],
                client=("127.0.0.1", 50001),
            )
        )
        assert st_d == 200

    st_disc_429, hdrs_429, _ = asyncio.run(
        _send_asgi_request(
            mw,
            method="GET",
            path="/.well-known/oauth-protected-resource",
            headers=[(b"host", b"mcp.example.com")],
            client=("127.0.0.1", 50002),
        )
    )
    assert st_disc_429 == 429
    assert _header_values(hdrs_429, b"retry-after") != []

    # Authenticated /mcp from SAME IP is completely unaffected by discovery flood!
    st_mcp, _, _ = asyncio.run(
        _send_asgi_request(
            mw,
            method="POST",
            path="/mcp",
            headers=_mcp_headers(ephemeral_token),
            body=_rpc_body(),
            client=("127.0.0.1", 50003),
        )
    )
    assert st_mcp == 200


def test_rfc9728_metadata_returns_404_when_oauth_disabled(ephemeral_token: str) -> None:
    """T-RFC9728 / SR-DISC-01 / V-OAuth-12: RFC 9728 metadata returns 404 when OAuth is disabled."""
    cfg = load_config({})
    digest = hashlib.sha256(ephemeral_token.encode("ascii")).digest()
    mw = HttpSecurityMiddleware(_make_capture_app(), cfg, digest)

    st, _, _ = asyncio.run(
        _send_asgi_request(
            mw,
            method="GET",
            path="/.well-known/oauth-protected-resource",
            headers=[(b"host", b"127.0.0.1:8080")],
        )
    )
    assert st == 404


# ---------------------------------------------------------------------------
# 5. Required trusted-proxy & isolated rate-limit bucket tests
# ---------------------------------------------------------------------------


def test_trusted_proxy_xff_parsing_and_rejection(ephemeral_token: str) -> None:
    """T-TrustedProxy / SR-NET-01 / V-OAuth-13: Untrusted XFF ignored; trusted XFF parsed right-to-left; duplicate/malformed/oversized XFF -> 400."""
    cfg = load_config(
        {
            "MCP_ALLOWED_HOSTS": "127.0.0.1:8080,mcp.example.com",
            "MCP_TRUSTED_PROXIES": "10.0.0.0/8, 127.0.0.1/32",
        }
    )
    digest = hashlib.sha256(ephemeral_token.encode("ascii")).digest()
    captured: list[RequestContext | None] = []
    mw = HttpSecurityMiddleware(_make_capture_app(captured), cfg, digest, global_rate_per_min=100)

    # 1. Untrusted peer sends X-Forwarded-For & Forwarded -> IGNORED, uses direct peer IP!
    st, _, _ = asyncio.run(
        _send_asgi_request(
            mw,
            headers=_mcp_headers(
                ephemeral_token,
                extra=[
                    (b"x-forwarded-for", b"203.0.113.99"),
                    (b"forwarded", b"for=203.0.113.99"),
                ],
            ),
            body=_rpc_body(),
            client=("198.51.100.10", 51000),
        )
    )
    assert st == 200
    assert captured[-1] is not None
    assert captured[-1].client_ip == "198.51.100.10"

    # 2. Trusted peer sends multi-hop X-Forwarded-For -> right-to-left strips trusted proxy hops!
    st, _, _ = asyncio.run(
        _send_asgi_request(
            mw,
            headers=_mcp_headers(
                ephemeral_token,
                extra=[(b"x-forwarded-for", b"1.2.3.4, 203.0.113.55, 10.1.2.3")],
            ),
            body=_rpc_body(),
            client=("10.0.0.5", 51001),
        )
    )
    assert st == 200
    assert captured[-1] is not None
    assert captured[-1].client_ip == "203.0.113.55"

    # 3. Trusted peer sends duplicate X-Forwarded-For -> 400
    st_dup, _, _ = asyncio.run(
        _send_asgi_request(
            mw,
            headers=_mcp_headers(
                ephemeral_token,
                extra=[
                    (b"x-forwarded-for", b"203.0.113.55"),
                    (b"x-forwarded-for", b"10.1.2.3"),
                ],
            ),
            body=_rpc_body(),
            client=("10.0.0.5", 51002),
        )
    )
    assert st_dup == 400

    # 4. Trusted peer sends malformed IP in X-Forwarded-For -> 400
    for bad_xff in (b"not-an-ip", b"203.0.113.55:8080", b"203.0.113.55, ", b"fe80::1%eth0"):
        st_bad, _, _ = asyncio.run(
            _send_asgi_request(
                mw,
                headers=_mcp_headers(ephemeral_token, extra=[(b"x-forwarded-for", bad_xff)]),
                body=_rpc_body(),
                client=("10.0.0.5", 51003),
            )
        )
        assert st_bad == 400

    # 5. Trusted peer sends > 16 hops in X-Forwarded-For -> 400
    seventeen_hops = ", ".join(f"203.0.113.{i}" for i in range(1, 18)).encode("ascii")
    st_hops, _, _ = asyncio.run(
        _send_asgi_request(
            mw,
            headers=_mcp_headers(ephemeral_token, extra=[(b"x-forwarded-for", seventeen_hops)]),
            body=_rpc_body(),
            client=("10.0.0.5", 51004),
        )
    )
    assert st_hops == 400


def test_independent_per_identity_and_per_ip_failed_auth_buckets(
    primary_keypair: tuple[RSAPrivateKey, dict[str, Any]],
) -> None:
    """T-RateLimit / SR-DOS-03 / V-13, V-24: Per-identity buckets isolate distinct OAuth identities; unvalidated JWT claims never split failed-auth IP buckets."""
    priv, jwk = primary_keypair
    cfg = _make_oauth_config()
    validator = OAuthValidator(cfg, transport=_make_idp_transport(ISSUER_GENERIC, [jwk]))
    mw = HttpSecurityMiddleware(
        _make_capture_app(),
        cfg,
        oauth_validator=validator,
        identity_rate_per_min=2,
        global_rate_per_min=100,
        failed_auth_per_min=2,
    )

    alice_tok = _mint_rs256_token(priv, sub="alice", oid="oid-alice")
    bob_tok = _mint_rs256_token(priv, sub="bob", oid="oid-bob")

    # Alice exhausts her per-identity bucket (2/min)
    for _ in range(2):
        st, _, _ = asyncio.run(
            _send_asgi_request(mw, headers=_mcp_headers(alice_tok), body=_rpc_body())
        )
        assert st == 200
    st_alice_429, _, _ = asyncio.run(
        _send_asgi_request(mw, headers=_mcp_headers(alice_tok), body=_rpc_body())
    )
    assert st_alice_429 == 429

    # Bob (even from the SAME IP!) has his own independent identity bucket -> 200!
    st_bob_ok, _, _ = asyncio.run(
        _send_asgi_request(mw, headers=_mcp_headers(bob_tok), body=_rpc_body())
    )
    assert st_bob_ok == 200

    # Attacker varying unvalidated `sub` claims in forged JWTs from same IP still hits per-IP failed-auth 429!
    attacker_ip = ("198.51.100.77", 45000)
    for i in range(2):
        forged = _mint_rs256_token(priv, sub=f"fake-user-{i}", iss="https://forged.example")
        st_f, _, _ = asyncio.run(
            _send_asgi_request(
                mw, headers=_mcp_headers(forged), body=_rpc_body(), client=attacker_ip
            )
        )
        assert st_f == 401
    forged_third = _mint_rs256_token(priv, sub="fake-user-999", iss="https://forged.example")
    st_f3, _, _ = asyncio.run(
        _send_asgi_request(
            mw, headers=_mcp_headers(forged_third), body=_rpc_body(), client=attacker_ip
        )
    )
    assert st_f3 == 429


# ---------------------------------------------------------------------------
# 6. Build l Stage 2 Remediation developer tests (NR-K-M1..M3, QA-K-M2, NR-K-L1, QA-K-L2)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_issuer",
    [
        "https://localhost/realms/main",
        "https://idp.localhost/realms/main",
        "https://127.0.0.1/realms/main",
        "https://169.254.169.254/realms/main",
        "https://0.0.0.0/realms/main",
        "https://224.0.0.1/realms/main",
        "https://255.255.255.255/realms/main",
        "https://[::1]/realms/main",
        "https://[fe80::1]/realms/main",
        "https://[fd00:ec2::254]/realms/main",
        "https://[ff02::1]/realms/main",
        "https://[::ffff:127.0.0.1]/realms/main",
        "https://[64:ff9b::169.254.169.254]/realms/main",
        "https://[64:ff9b:1::1]/realms/main",
        "https://[::ffff:0:127.0.0.1]/realms/main",
        "https://[2002:7f00:0001::1]/realms/main",
        "https://[2001:0:4136:e378:8000:63bf:80ff:fffe]/realms/main",
        "https://[2001:0:4136:e378:8000:63bf:5601:5601]/realms/main",
    ],
)
def test_nr_k_m1_config_rejects_self_protected_literal_and_localhost_issuers(
    bad_issuer: str,
) -> None:
    """NR-K-M1 / T-OAuth-SSRF / SR-SSRF-01 / V-OAuth-14: Config rejects localhost and self-protected IPv4/IPv6 issuers."""
    with pytest.raises(ConfigError):
        _make_oauth_config(issuers=bad_issuer)


@pytest.mark.parametrize(
    "dns_answers",
    [
        ["127.0.0.1"],
        ["169.254.169.254"],
        ["0.0.0.0"],
        ["224.0.0.1"],
        ["::1"],
        ["fe80::1"],
        ["fd00:ec2::254"],
        ["ff02::1"],
        ["::ffff:127.0.0.1"],
        ["64:ff9b::169.254.169.254"],
        ["64:ff9b:1::1"],
        ["::ffff:0:127.0.0.1"],
        ["2002:7f00:0001::1"],
        ["2001:0:4136:e378:8000:63bf:80ff:fffe"],
        ["2001:0:4136:e378:8000:63bf:5601:5601"],
        ["93.184.216.34", "127.0.0.1"],
    ],
)
def test_nr_k_m1_pinned_backend_rejects_any_self_protected_dns_answer(
    primary_keypair: tuple[RSAPrivateKey, dict[str, Any]],
    dns_answers: list[str],
) -> None:
    """NR-K-M1 / T-OAuth-SSRF / SR-SSRF-01 / V-OAuth-14: Reject discovery/JWKS fetch if ANY DNS answer is self-protected."""
    priv, _jwk = primary_keypair
    cfg = _make_oauth_config()
    connect_calls: list[tuple[str, int]] = []

    class _SpyBackend(httpcore.AsyncNetworkBackend):
        async def connect_tcp(
            self,
            host: str,
            port: int,
            timeout: float | None = None,
            local_address: str | None = None,
            socket_options: Any = None,
        ) -> httpcore.AsyncNetworkStream:
            connect_calls.append((host, port))
            raise AssertionError("connect_tcp must never be called for self-protected DNS answers")

        async def connect_unix_socket(
            self, path: str, timeout: float | None = None, socket_options: Any = None
        ) -> httpcore.AsyncNetworkStream:
            raise AssertionError("unix socket disallowed")

        async def sleep(self, seconds: float) -> None:
            await asyncio.sleep(seconds)

    transport = _PinnedAsyncHTTPTransport(
        ssl_context=ssl.create_default_context(),
        resolver=lambda _host: list(dns_answers),
        inner_backend=_SpyBackend(),
    )
    validator = OAuthValidator(cfg, transport=transport)
    tok = _mint_rs256_token(priv)
    with pytest.raises(OAuthUnauthorizedError):
        asyncio.run(validator.validate_token(tok))
    assert connect_calls == []


def test_nr_k_m1_rejects_self_protected_jwks_uri_literal_and_dns(
    primary_keypair: tuple[RSAPrivateKey, dict[str, Any]],
) -> None:
    """NR-K-M1 / T-OAuth-SSRF / SR-SSRF-01 / V-OAuth-14: Discovery returning self-protected jwks_uri fails closed 401."""
    priv, jwk = primary_keypair
    cfg = _make_oauth_config()

    # 1. Literal metadata IP in jwks_uri rejected before fetch
    for bad_jwks_uri in (
        "https://169.254.169.254/jwks.json",
        "https://localhost/jwks.json",
        "https://[::ffff:127.0.0.1]/jwks.json",
    ):
        calls: list[str] = []
        transport = _make_idp_transport(
            ISSUER_GENERIC, [jwk], jwks_uri=bad_jwks_uri, call_log=calls
        )
        validator = OAuthValidator(cfg, transport=transport)
        with pytest.raises(OAuthUnauthorizedError):
            asyncio.run(validator.validate_token(_mint_rs256_token(priv)))
        assert bad_jwks_uri not in calls

    # 2. Hostname jwks_uri resolving to self-protected IP rejected even when issuer host is public
    jwks_host = "jwks-evil.example.net"
    calls2: list[str] = []
    transport2 = _make_idp_transport(
        ISSUER_GENERIC,
        [jwk],
        jwks_uri=f"https://{jwks_host}/jwks.json",
        call_log=calls2,
    )

    def split_resolver(host: str) -> list[str]:
        if host == jwks_host:
            return ["93.184.216.34", "169.254.169.254"]
        return ["93.184.216.34"]

    validator2 = OAuthValidator(cfg, transport=transport2, resolver=split_resolver)
    with pytest.raises(OAuthUnauthorizedError):
        asyncio.run(validator2.validate_token(_mint_rs256_token(priv)))
    assert f"https://{jwks_host}/jwks.json" not in calls2


def test_nr_k_m1_pinned_transport_connects_to_pinned_ip_with_hostname_sni(
    primary_keypair: tuple[RSAPrivateKey, dict[str, Any]],
) -> None:
    """NR-K-M1 / T-OAuth-SSRF / SR-SSRF-01 / V-OAuth-14: TCP pins validated IP while preserving hostname SNI & Host header."""
    priv, jwk = primary_keypair
    cfg = _make_oauth_config()
    pinned_ip = "93.184.216.34"
    tcp_targets: list[tuple[str, int]] = []
    tls_handshakes: list[tuple[str | None, ssl.SSLContext]] = []
    wire_requests: list[bytes] = []

    discovery_body = json.dumps(
        {"issuer": ISSUER_GENERIC, "jwks_uri": f"{ISSUER_GENERIC}/jwks.json"}
    ).encode("utf-8")
    jwks_body = json.dumps({"keys": [jwk]}).encode("utf-8")

    class _RecordingStream(httpcore.AsyncNetworkStream):
        def __init__(self) -> None:
            self._req = bytearray()
            self._resp = bytearray()
            self._prepared = False

        async def start_tls(
            self,
            ssl_context: ssl.SSLContext,
            server_hostname: str | None = None,
            timeout: float | None = None,
        ) -> httpcore.AsyncNetworkStream:
            tls_handshakes.append((server_hostname, ssl_context))
            return self

        async def write(self, buffer: bytes, timeout: float | None = None) -> None:
            self._req.extend(buffer)
            if not self._prepared and b"\r\n\r\n" in self._req:
                self._prepared = True
                raw = bytes(self._req)
                wire_requests.append(raw)
                first_line = raw.split(b"\r\n", 1)[0].decode("ascii")
                target_path = first_line.split(" ")[1]
                body = (
                    discovery_body
                    if target_path.endswith("/.well-known/openid-configuration")
                    else jwks_body
                )
                self._resp.extend(
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: application/json\r\n"
                    b"Content-Length: " + str(len(body)).encode("ascii") + b"\r\n"
                    b"Connection: close\r\n\r\n" + body
                )

        async def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
            chunk = bytes(self._resp[:max_bytes])
            del self._resp[:max_bytes]
            return chunk

        async def aclose(self) -> None:
            return

        def get_extra_info(self, info: str) -> Any:
            if info == "is_readable":
                return False
            return None

    class _RecordingBackend(httpcore.AsyncNetworkBackend):
        async def connect_tcp(
            self,
            host: str,
            port: int,
            timeout: float | None = None,
            local_address: str | None = None,
            socket_options: Any = None,
        ) -> httpcore.AsyncNetworkStream:
            tcp_targets.append((host, port))
            return _RecordingStream()

        async def connect_unix_socket(
            self, path: str, timeout: float | None = None, socket_options: Any = None
        ) -> httpcore.AsyncNetworkStream:
            raise AssertionError("unix socket disallowed")

        async def sleep(self, seconds: float) -> None:
            await asyncio.sleep(seconds)

    ssl_ctx = oauth_mod._build_tls_context()
    transport = _PinnedAsyncHTTPTransport(
        ssl_context=ssl_ctx,
        resolver=lambda _host: [pinned_ip],
        inner_backend=_RecordingBackend(),
    )
    validator = OAuthValidator(cfg, transport=transport)
    principal = asyncio.run(validator.validate_token(_mint_rs256_token(priv)))

    assert principal.auth_mode == "oauth"
    assert principal.sub == "user-123"
    # TCP connections used the validated numeric IP (never the hostname).
    assert tcp_targets == [(pinned_ip, 443), (pinned_ip, 443)]
    # TLS handshakes preserved original hostname SNI and verified SSLContext.
    assert len(tls_handshakes) == 2
    for sni_host, ctx in tls_handshakes:
        assert sni_host == "idp.example.com"
        assert ctx is ssl_ctx
        assert ctx.check_hostname is True
        assert ctx.verify_mode == ssl.CERT_REQUIRED
    # Wire HTTP requests sent original Host header and Accept-Encoding: identity.
    assert len(wire_requests) == 2
    for req_bytes in wire_requests:
        lower = req_bytes.lower()
        assert b"host: idp.example.com\r\n" in lower
        assert b"accept-encoding: identity\r\n" in lower


def test_nr_k_m2_cold_start_and_expired_cache_failure_backoff_cooldown(
    primary_keypair: tuple[RSAPrivateKey, dict[str, Any]],
) -> None:
    """NR-K-M2 / T-OAuth-Backoff / SR-DOS-04 / V-OAuth-15: Cold-start and expired-cache failures activate per-issuer backoff cooldown."""
    priv, jwk = primary_keypair
    cfg = _make_oauth_config()
    now_box = [1000.0]
    outage = [True]
    fetch_count = [0]

    def handler(request: httpx.Request) -> httpx.Response:
        fetch_count[0] += 1
        if outage[0]:
            raise httpx.ConnectError("idp unreachable", request=request)
        if str(request.url).endswith("/.well-known/openid-configuration"):
            return httpx.Response(
                200,
                json={"issuer": ISSUER_GENERIC, "jwks_uri": f"{ISSUER_GENERIC}/jwks.json"},
            )
        return httpx.Response(200, json={"keys": [jwk]})

    validator = OAuthValidator(
        cfg,
        transport=httpx.MockTransport(handler),
        jwks_ttl_s=60.0,
        failure_cooldown_s=30.0,
        clock=lambda: now_box[0],
    )
    tok = _mint_rs256_token(priv)

    # 1. Cold-start (empty cache) failure records failure backoff.
    with pytest.raises(OAuthUnauthorizedError):
        asyncio.run(validator.validate_token(tok))
    assert fetch_count[0] == 1
    assert validator._issuer_failure_until[ISSUER_GENERIC] == 1030.0

    # 2. Subsequent requests within cooldown fail closed immediately without hitting IdP.
    for delta in (1.0, 5.0, 15.0, 29.0):
        now_box[0] = 1000.0 + delta
        with pytest.raises(OAuthUnauthorizedError):
            asyncio.run(validator.validate_token(tok))
    assert fetch_count[0] == 1

    # 3. After cooldown elapses and IdP recovers, fetch succeeds and clears backoff.
    outage[0] = False
    now_box[0] = 1031.0
    principal = asyncio.run(validator.validate_token(tok))
    assert principal.sub == "user-123"
    assert ISSUER_GENERIC not in validator._issuer_failure_until
    fetches_after_warm = fetch_count[0]

    # 4. Cache expires during new outage -> 1 failed attempt activates backoff again.
    outage[0] = True
    now_box[0] = 1100.0
    with pytest.raises(OAuthUnauthorizedError):
        asyncio.run(validator.validate_token(tok))
    assert fetch_count[0] == fetches_after_warm + 1

    # Repeated requests during expired-cache outage cooldown do NOT hammer IdP.
    for delta in (1.0, 10.0, 25.0):
        now_box[0] = 1100.0 + delta
        with pytest.raises(OAuthUnauthorizedError):
            asyncio.run(validator.validate_token(tok))
    assert fetch_count[0] == fetches_after_warm + 1


def test_nr_k_m2_pre_auth_fetch_deadline_bounds_stalled_idp(
    primary_keypair: tuple[RSAPrivateKey, dict[str, Any]],
) -> None:
    """NR-K-M2 / T-OAuth-Backoff / SR-DOS-04 / V-OAuth-15: Bounded pre-auth fetch deadline cancels stalled IdP fetch and enters backoff."""
    priv, _jwk = primary_keypair
    cfg = _make_oauth_config()
    now_box = [2000.0]
    attempts = [0]

    class _SlowTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            attempts[0] += 1
            await asyncio.sleep(5.0)
            return httpx.Response(200, json={})

    validator = OAuthValidator(
        cfg,
        transport=_SlowTransport(),
        fetch_deadline_s=0.1,
        failure_cooldown_s=30.0,
        clock=lambda: now_box[0],
    )
    tok = _mint_rs256_token(priv)
    started = time.monotonic()
    with pytest.raises(OAuthUnauthorizedError):
        asyncio.run(validator.validate_token(tok))
    elapsed = time.monotonic() - started
    assert elapsed < 1.0
    assert attempts[0] == 1

    # Immediate retry during cooldown fails fast with zero IdP attempts.
    with pytest.raises(OAuthUnauthorizedError):
        asyncio.run(validator.validate_token(tok))
    assert attempts[0] == 1


def test_nr_k_m3_allowed_tenant_ids_requires_tid_for_all_issuers(
    primary_keypair: tuple[RSAPrivateKey, dict[str, Any]],
) -> None:
    """NR-K-M3 / T-OAuth-TenantRequired / SR-AUTHZ-02 / V-OAuth-16: Non-empty allowed_tenant_ids requires tid claim for non-Entra issuers too."""
    priv, jwk = primary_keypair
    cfg = _make_oauth_config(
        issuers=ISSUER_GENERIC,
        tenants="tenant-alpha,tenant-beta",
    )
    validator = OAuthValidator(cfg, transport=_make_idp_transport(ISSUER_GENERIC, [jwk]))
    mw = HttpSecurityMiddleware(
        _make_capture_app(), cfg, oauth_validator=validator, failed_auth_per_min=50
    )

    # Missing tid, empty tid, whitespace tid, and unlisted tid must ALL fail closed (401).
    for bad_tid in (None, "", "   ", "tenant-gamma"):
        tok = _mint_rs256_token(priv, iss=ISSUER_GENERIC, tid=bad_tid)
        st, _, body = asyncio.run(
            _send_asgi_request(mw, headers=_mcp_headers(tok), body=_rpc_body())
        )
        assert st == 401, f"Expected 401 for tid={bad_tid!r}, got {st}"
        assert json.loads(body) == {"error": "unauthorized"}

    # Allowed tid succeeds (200) and populates principal.tid.
    ok_tok = _mint_rs256_token(priv, iss=ISSUER_GENERIC, tid="tenant-alpha")
    captured: list[RequestContext | None] = []
    mw_ok = HttpSecurityMiddleware(_make_capture_app(captured), cfg, oauth_validator=validator)
    st_ok, _, _ = asyncio.run(
        _send_asgi_request(mw_ok, headers=_mcp_headers(ok_tok), body=_rpc_body())
    )
    assert st_ok == 200
    assert captured[0] is not None
    assert captured[0].principal.tid == "tenant-alpha"


@pytest.mark.parametrize(
    "bad_encoding",
    ["gzip", "deflate", "br", "zstd", "GZIP", "identity, gzip"],
)
def test_qa_k_m2_rejects_compressed_content_encoding_before_reading_body(
    primary_keypair: tuple[RSAPrivateKey, dict[str, Any]],
    bad_encoding: str,
) -> None:
    """QA-K-M2 / T-OAuth-DecompressionBomb / SR-DOS-02 / V-OAuth-17: Reject non-identity Content-Encoding before reading body; send Accept-Encoding: identity."""
    priv, jwk = primary_keypair
    cfg = _make_oauth_config()
    seen_accept_encodings: list[str | None] = []
    body_read = [False]
    compressed_bomb = gzip.compress(json.dumps({"keys": [jwk]}).encode("utf-8"))

    class _TrapStream(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            body_read[0] = True
            yield compressed_bomb

        async def aclose(self) -> None:
            return

    def handler(request: httpx.Request) -> httpx.Response:
        seen_accept_encodings.append(request.headers.get("accept-encoding"))
        if str(request.url).endswith("/.well-known/openid-configuration"):
            return httpx.Response(
                200,
                json={"issuer": ISSUER_GENERIC, "jwks_uri": f"{ISSUER_GENERIC}/jwks.json"},
                headers={"content-encoding": "identity"},
            )
        return httpx.Response(
            200,
            stream=_TrapStream(),
            headers={"content-encoding": bad_encoding},
        )

    validator = OAuthValidator(cfg, transport=httpx.MockTransport(handler))
    with pytest.raises(OAuthUnauthorizedError):
        asyncio.run(validator.validate_token(_mint_rs256_token(priv)))

    assert seen_accept_encodings == ["identity", "identity"]
    assert body_read[0] is False


def test_qa_k_m2_uses_aiter_raw_and_allows_identity_or_empty_content_encoding(
    primary_keypair: tuple[RSAPrivateKey, dict[str, Any]],
) -> None:
    """QA-K-M2 / T-OAuth-DecompressionBomb / SR-DOS-02 / V-OAuth-17: _fetch_json_bounded uses aiter_raw() and accepts identity/empty Content-Encoding."""
    source = inspect.getsource(OAuthValidator._fetch_json_bounded)
    assert "aiter_raw" in source
    assert "aiter_bytes" not in source

    priv, jwk = primary_keypair
    cfg = _make_oauth_config()
    for ok_encoding in ("identity", "IDENTITY", ""):
        def handler(request: httpx.Request, enc: str = ok_encoding) -> httpx.Response:
            assert request.headers.get("accept-encoding") == "identity"
            if str(request.url).endswith("/.well-known/openid-configuration"):
                return httpx.Response(
                    200,
                    json={"issuer": ISSUER_GENERIC, "jwks_uri": f"{ISSUER_GENERIC}/jwks.json"},
                    headers={"content-encoding": enc},
                )
            return httpx.Response(
                200,
                json={"keys": [jwk]},
                headers={"content-encoding": enc},
            )

        validator = OAuthValidator(cfg, transport=httpx.MockTransport(handler))
        principal = asyncio.run(validator.validate_token(_mint_rs256_token(priv)))
        assert principal.sub == "user-123"


def test_nr_k_l1_auth_forbidden_403_logs_verified_principal_attribution(
    primary_keypair: tuple[RSAPrivateKey, dict[str, Any]],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """NR-K-L1 / T-OAuth-Audit403 / SR-AUD-01 / V-OAuth-19: 403 auth_forbidden audit logs include verified iss, sub, oid, tid, client_id without leaking token."""
    priv, jwk = primary_keypair
    cfg = _make_oauth_config(
        issuers=ISSUER_ENTRA_V2,
        tenants=ENTRA_TID,
        clients="allowed-client",
        scopes="netrecon.execute",
    )
    validator = OAuthValidator(cfg, transport=_make_idp_transport(ISSUER_ENTRA_V2, [jwk]))
    mw = HttpSecurityMiddleware(_make_capture_app(), cfg, oauth_validator=validator)

    # 1. Missing required scope -> 403 with verified principal attribution
    tok_missing_scope = _mint_rs256_token(
        priv,
        iss=ISSUER_ENTRA_V2,
        sub="sub-scope-denied",
        oid="oid-scope-denied",
        tid=ENTRA_TID,
        azp="allowed-client",
        scp="netrecon.other",
    )
    with pytest.raises(OAuthForbiddenError) as scope_exc:
        asyncio.run(validator.validate_token(tok_missing_scope))
    assert scope_exc.value.principal is not None
    assert scope_exc.value.principal.iss == ISSUER_ENTRA_V2
    assert scope_exc.value.principal.sub == "sub-scope-denied"
    assert scope_exc.value.principal.oid == "oid-scope-denied"
    assert scope_exc.value.principal.tid == ENTRA_TID
    assert scope_exc.value.principal.client_id == "allowed-client"

    capsys.readouterr()
    st1, _, _ = asyncio.run(
        _send_asgi_request(
            mw,
            headers=_mcp_headers(tok_missing_scope),
            body=_rpc_body(),
            client=("198.51.100.42", 55100),
        )
    )
    assert st1 == 403
    err1 = capsys.readouterr().err
    assert tok_missing_scope not in err1
    events1 = [json.loads(line) for line in err1.splitlines() if line.strip()]
    forbidden1 = [ev for ev in events1 if ev.get("event") == "auth_forbidden"]
    assert len(forbidden1) == 1
    assert forbidden1[0]["status"] == "403"
    assert forbidden1[0]["client"] == "198.51.100.42"
    assert forbidden1[0]["iss"] == ISSUER_ENTRA_V2
    assert forbidden1[0]["sub"] == "sub-scope-denied"
    assert forbidden1[0]["oid"] == "oid-scope-denied"
    assert forbidden1[0]["tid"] == ENTRA_TID
    assert forbidden1[0]["client_id"] == "allowed-client"

    # 2. Disallowed client_id with absent oid -> 403 attribution logs "" (not "None")
    tok_bad_client = _mint_rs256_token(
        priv,
        iss=ISSUER_ENTRA_V2,
        sub="sub-client-denied",
        oid=None,
        tid=ENTRA_TID,
        azp="rogue-client",
        scp="netrecon.execute",
    )
    capsys.readouterr()
    st2, _, _ = asyncio.run(
        _send_asgi_request(
            mw,
            headers=_mcp_headers(tok_bad_client),
            body=_rpc_body(),
            client=("198.51.100.43", 55101),
        )
    )
    assert st2 == 403
    err2 = capsys.readouterr().err
    assert tok_bad_client not in err2
    events2 = [json.loads(line) for line in err2.splitlines() if line.strip()]
    forbidden2 = [ev for ev in events2 if ev.get("event") == "auth_forbidden"]
    assert len(forbidden2) == 1
    assert forbidden2[0]["iss"] == ISSUER_ENTRA_V2
    assert forbidden2[0]["sub"] == "sub-client-denied"
    assert forbidden2[0]["oid"] == ""
    assert forbidden2[0]["tid"] == ENTRA_TID
    assert forbidden2[0]["client_id"] == "rogue-client"


def test_qa_k_l2_oauth_validator_uses_ssl_create_default_context_honoring_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """QA-K-L2 / T-OAuth-TLSContext / SR-TLS-01 / V-OAuth-20: OAuthValidator builds TLS context via ssl.create_default_context() instead of verify=True."""
    source = inspect.getsource(oauth_mod)
    assert "verify=True" not in source

    called_contexts: list[ssl.SSLContext] = []
    real_create_default_context = ssl.create_default_context

    def spy_create_default_context(*args: Any, **kwargs: Any) -> ssl.SSLContext:
        ctx = real_create_default_context(*args, **kwargs)
        called_contexts.append(ctx)
        return ctx

    monkeypatch.setattr(ssl, "create_default_context", spy_create_default_context)
    cfg = _make_oauth_config()
    validator = OAuthValidator(cfg)
    try:
        assert len(called_contexts) >= 1
        assert validator._ssl_context is called_contexts[0]
        assert isinstance(validator._ssl_context, ssl.SSLContext)
        assert validator._ssl_context.minimum_version == ssl.TLSVersion.TLSv1_2
        assert validator._ssl_context.verify_mode == ssl.CERT_REQUIRED
        assert validator._ssl_context.check_hostname is True
        assert isinstance(validator._client._transport, _PinnedAsyncHTTPTransport)
        assert validator._client._transport._ssl_context is validator._ssl_context
        assert isinstance(
            validator._client._transport._network_backend, _PinnedAsyncNetworkBackend
        )
    finally:
        asyncio.run(validator.aclose())


def test_injected_client_keeps_endpoint_and_response_limits(monkeypatch: pytest.MonkeyPatch) -> None:
    """A mock client needs no DNS, but must still enforce endpoint and body limits."""
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        response = httpx.Response(200, content=b'{"value":1}')
        del response.headers["content-length"]
        return response

    def unexpected_dns(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("mock requests must not resolve DNS")

    monkeypatch.setattr(socket, "getaddrinfo", unexpected_dns)
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    validator = OAuthValidator(_make_oauth_config(), http_client=client)

    async def exercise() -> None:
        assert await validator._fetch_json_bounded("https://idp.example.com/test", 11) == {"value": 1}
        with pytest.raises(oauth_mod._FetchError, match="size limit"):
            await validator._fetch_json_bounded("https://idp.example.com/test", 10)
        for url in ("http://idp.example.com", "https://localhost", "https://127.0.0.1"):
            with pytest.raises(oauth_mod._FetchError, match="Invalid URL"):
                await validator._fetch_json_bounded(url, 100)
        await client.aclose()

    asyncio.run(exercise())
    assert len(requests) == 2
    assert all(request.headers["accept-encoding"] == "identity" for request in requests)


def test_injected_client_honors_explicit_dns_resolver() -> None:
    """Explicit resolver results are checked before an injected client is called."""
    calls: list[str] = []

    def resolver(host: str) -> list[str]:
        calls.append(host)
        return ["127.0.0.1"]

    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("self-protected DNS answer must stop the request")

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    validator = OAuthValidator(_make_oauth_config(), http_client=client, resolver=resolver)

    async def exercise() -> None:
        with pytest.raises(oauth_mod._FetchError, match="denied or unresolved"):
            await validator._fetch_json_bounded("https://idp.example.com/test", 100)
        await client.aclose()

    asyncio.run(exercise())
    assert calls == ["idp.example.com"]
