"""Offline RSA/JWKS/JWT test helpers for OAuth 2.0 tests."""

from __future__ import annotations

import base64
import functools
import hashlib
import hmac
import json
import time
from collections.abc import Mapping, Sequence
from typing import Any

import httpx
import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey

from netrecon_mcp.config import Config, load_config
from netrecon_mcp.oauth import OAuthValidator

ISSUER_GENERIC = "https://idp.example.com/realms/main"
ENTRA_TID = "11111111-2222-3333-4444-555555555555"
ENTRA_OTHER_TID = "99999999-8888-7777-6666-555555555555"
ISSUER_ENTRA_V2 = f"https://login.microsoftonline.com/{ENTRA_TID}/v2.0"
ISSUER_ENTRA_V1 = f"https://sts.windows.net/{ENTRA_TID}/"
AUDIENCE = "https://mcp.example.com/mcp"
PUBLIC_ORIGIN = "https://mcp.example.com"
REQUIRED_SCOPE = "netrecon.execute"


def b64url(data: bytes) -> str:
    """Return unpadded base64url ASCII string."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_uint(value: int) -> str:
    """Return big-endian unpadded base64url encoding of an unsigned integer."""
    length = (value.bit_length() + 7) // 8
    return b64url(value.to_bytes(length, "big"))


def generate_rsa_keypair(kid: str = "key-1") -> tuple[RSAPrivateKey, dict[str, Any]]:
    """Generate a 2048-bit RSA private key and matching RS256 public JWK dict."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_nums = private_key.public_key().public_numbers()
    jwk = {
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "kid": kid,
        "n": b64url_uint(pub_nums.n),
        "e": b64url_uint(pub_nums.e),
    }
    return private_key, jwk


@functools.lru_cache(maxsize=8)
def cached_rsa_keypair(kid: str = "key-1") -> tuple[RSAPrivateKey, dict[str, Any]]:
    """Return a cached 2048-bit RSA keypair and public JWK for fast offline tests."""
    return generate_rsa_keypair(kid)


def build_jwks(keys: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """Build a JWKS JSON object from a sequence of public JWK dicts."""
    return {"keys": [dict(k) for k in keys]}


def mint_jwt(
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
    scp: str | list[str] | None = REQUIRED_SCOPE,
    scope: str | None = None,
    roles: list[str] | None = None,
    exp: int | None = None,
    nbf: int | None = None,
    exp_offset: int = 300,
    nbf_offset: int = -10,
    alg: str = "RS256",
    hs256_secret: bytes | None = None,
    extra_claims: dict[str, Any] | None = None,
    extra_headers: dict[str, Any] | None = None,
) -> str:
    """Mint a signed (RS256/HS256) or unsigned (alg=none) JWT for offline tests."""
    now = int(time.time())
    payload: dict[str, Any] = {
        "iss": iss,
        "aud": aud,
        "exp": exp if exp is not None else now + exp_offset,
        "nbf": nbf if nbf is not None else now + nbf_offset,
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

    if alg == "RS256":
        return jwt.encode(payload, private_key, algorithm="RS256", headers=headers)

    raw_header: dict[str, Any] = {"alg": alg, "typ": "JWT", **headers}
    header_b64 = b64url(json.dumps(raw_header).encode("utf-8"))
    payload_b64 = b64url(json.dumps(payload).encode("utf-8"))
    if alg == "none":
        return f"{header_b64}.{payload_b64}."
    if alg == "HS256":
        secret = hs256_secret
        if secret is None:
            secret = private_key.public_key().public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        sig_b64 = b64url(hmac.new(secret, signing_input, hashlib.sha256).digest())
        return f"{header_b64}.{payload_b64}.{sig_b64}"
    raise ValueError(f"Unsupported test JWT algorithm: {alg}")


def make_oauth_env(
    *,
    issuers: str = ISSUER_GENERIC,
    audiences: str = AUDIENCE,
    scopes: str = REQUIRED_SCOPE,
    public_origin: str = PUBLIC_ORIGIN,
    tenants: str = "",
    clients: str = "",
    trusted_proxies: str = "",
    allowed_hosts: str = "127.0.0.1:8080,localhost:8080,mcp.example.com",
    allowed_origins: str = "",
    extra: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Build an environment mapping for an OAuth-enabled streamable-http Config."""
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
    if allowed_origins:
        env["MCP_ALLOWED_ORIGINS"] = allowed_origins
    if extra:
        env.update(extra)
    return env


def make_oauth_config(
    *,
    issuers: str = ISSUER_GENERIC,
    audiences: str = AUDIENCE,
    scopes: str = REQUIRED_SCOPE,
    public_origin: str = PUBLIC_ORIGIN,
    tenants: str = "",
    clients: str = "",
    trusted_proxies: str = "",
    allowed_hosts: str = "127.0.0.1:8080,localhost:8080,mcp.example.com",
    allowed_origins: str = "",
    extra: Mapping[str, str] | None = None,
) -> Config:
    """Build a validated OAuth-enabled Config via load_config."""
    return load_config(
        make_oauth_env(
            issuers=issuers,
            audiences=audiences,
            scopes=scopes,
            public_origin=public_origin,
            tenants=tenants,
            clients=clients,
            trusted_proxies=trusted_proxies,
            allowed_hosts=allowed_hosts,
            allowed_origins=allowed_origins,
            extra=extra,
        )
    )


def make_idp_transport(
    issuer: str,
    jwks_keys: Sequence[dict[str, Any]],
    *,
    jwks_uri: str | None = None,
    meta_issuer: str | None = None,
    discovery_path_mode: str = "oidc",
    call_log: list[str] | None = None,
) -> httpx.MockTransport:
    """Build an offline httpx.MockTransport serving OIDC/RFC8414 metadata and JWKS."""
    resolved_jwks_uri = jwks_uri or f"{issuer.rstrip('/')}/jwks.json"
    resolved_meta_issuer = meta_issuer if meta_issuer is not None else issuer
    jwks_doc = build_jwks(jwks_keys)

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
            return httpx.Response(200, json=jwks_doc)
        return httpx.Response(404)

    return httpx.MockTransport(handler)


def make_oauth_validator(
    config: Config,
    jwks_keys: Sequence[dict[str, Any]],
    *,
    issuer: str | None = None,
    jwks_uri: str | None = None,
    meta_issuer: str | None = None,
    discovery_path_mode: str = "oidc",
    call_log: list[str] | None = None,
    **validator_kwargs: Any,
) -> OAuthValidator:
    """Build an OAuthValidator backed by an offline mocked JWKS transport."""
    resolved_issuer = issuer or config.oauth_issuers[0]
    transport = make_idp_transport(
        resolved_issuer,
        jwks_keys,
        jwks_uri=jwks_uri,
        meta_issuer=meta_issuer,
        discovery_path_mode=discovery_path_mode,
        call_log=call_log,
    )
    return OAuthValidator(config, transport=transport, **validator_kwargs)
