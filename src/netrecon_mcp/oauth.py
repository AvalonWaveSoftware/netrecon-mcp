"""OAuth 2.0 / OIDC Resource-Server RS256 JWT validator and bounded JWKS cache."""
import asyncio
import base64
import binascii
import json
import re
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Literal
from urllib.parse import urlsplit

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from jwt.algorithms import RSAAlgorithm
from jwt.exceptions import InvalidTokenError

from .config import Config, _authority, extract_entra_tenant_id
from .sanitize import log_event

ALLOWED_ALGS: frozenset[str] = frozenset({"RS256"})
FORBIDDEN_HEADER_PARAMS: frozenset[str] = frozenset({"jku", "x5u", "jwk", "x5c", "crit"})
MAX_TOKEN_BYTES = 8192
MAX_DISCOVERY_BYTES = 256 * 1024
MAX_JWKS_BYTES = 256 * 1024
MAX_JWKS_KEYS = 64
MIN_RSA_KEY_BITS = 2048
MAX_JSON_DEPTH = 16
DEFAULT_JWKS_TTL_S = 300.0
DEFAULT_UNKNOWN_KID_COOLDOWN_S = 30.0
DEFAULT_LEEWAY_S = 60
DEFAULT_CONNECT_TIMEOUT_S = 3.0
DEFAULT_READ_TIMEOUT_S = 5.0

_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_KID_RE = re.compile(r"^[\x21-\x7e]{1,256}$")
_DIGITS_RE = re.compile(r"^[0-9]{1,20}$")


@dataclass(frozen=True)
class AuthPrincipal:
    auth_mode: Literal["bearer", "oauth"]
    iss: str | None = None
    sub: str | None = None
    oid: str | None = None
    tid: str | None = None
    client_id: str | None = None
    scopes: tuple[str, ...] = ()
    roles: tuple[str, ...] = ()


class OAuthError(Exception):
    """Base exception for OAuth validation failures."""


class OAuthUnauthorizedError(OAuthError):
    """Invalid, expired, untrusted, or unverifiable token (maps to HTTP 401)."""

    def __init__(self, message: str = "Unauthorized") -> None:
        super().__init__(message)


class OAuthForbiddenError(OAuthError):
    """Cryptographically valid token lacking required scope/role/client authorization (HTTP 403)."""

    def __init__(self, code: str = "insufficient_scope", message: str = "Forbidden") -> None:
        self.code = code
        self.message = message
        super().__init__(message)


class _DiscoveryNotFoundError(Exception):
    pass


class _FetchError(Exception):
    pass


@dataclass
class _IssuerJWKSCache:
    keys: dict[str, RSAPublicKey]
    expires_at: float
    last_unknown_kid_refresh_at: float = float("-inf")


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


def _reject_json_constant(_value: str) -> Any:
    raise ValueError("Invalid JSON constant")


def _json_depth(value: Any, current: int = 0) -> int:
    if current > MAX_JSON_DEPTH:
        return current
    if isinstance(value, dict):
        return max((_json_depth(v, current + 1) for v in value.values()), default=current + 1)
    if isinstance(value, list):
        return max((_json_depth(v, current + 1) for v in value), default=current + 1)
    return current


def _parse_strict_json_object(raw: bytes) -> dict[str, Any]:
    try:
        doc = json.loads(
            raw.decode("utf-8", errors="strict"),
            object_pairs_hook=_unique_json_object,
            parse_constant=_reject_json_constant,
        )
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise ValueError("Invalid JSON") from exc
    if not isinstance(doc, dict) or _json_depth(doc) > MAX_JSON_DEPTH:
        raise ValueError("Invalid JSON object")
    return doc


def _b64url_decode(segment: str) -> bytes:
    if not segment or not _B64URL_RE.fullmatch(segment) or len(segment) % 4 == 1:
        raise ValueError("Invalid base64url segment")
    padded = segment + "=" * (-len(segment) % 4)
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except (ValueError, binascii.Error) as exc:
        raise ValueError("Invalid base64url encoding") from exc


def _validate_https_endpoint_url(url: str) -> str:
    if not isinstance(url, str) or not url.startswith("https://") or len(url) > 2048:
        raise ValueError("Endpoint URL must be bounded https://")
    if any(ord(c) <= 32 or ord(c) >= 127 for c in url):
        raise ValueError("Invalid characters in URL")
    if "#" in url or "\\" in url:
        raise ValueError("Fragment or backslash not allowed in URL")
    parsed = urlsplit(url)
    if (
        parsed.scheme != "https"
        or parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
        or not _authority(parsed.netloc)
        or parsed.fragment
    ):
        raise ValueError("Invalid HTTPS endpoint URL")
    if parsed.path:
        if any(seg in (".", "..") for seg in parsed.path.split("/")):
            raise ValueError("Dot segment not allowed in URL path")
    return url


def _discovery_urls_for_issuer(issuer: str) -> tuple[str, ...]:
    issuer_trimmed = issuer.rstrip("/")
    parsed = urlsplit(issuer)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    path = parsed.path.rstrip("/")
    candidates = [
        f"{issuer_trimmed}/.well-known/openid-configuration",
        f"{origin}/.well-known/oauth-authorization-server{path}",
        f"{issuer_trimmed}/.well-known/oauth-authorization-server",
    ]
    deduped: list[str] = []
    for candidate in candidates:
        if candidate not in deduped:
            deduped.append(candidate)
    return tuple(deduped)


def _is_valid_claim_str(value: Any, *, max_len: int = 256) -> bool:
    return (
        isinstance(value, str)
        and 1 <= len(value) <= max_len
        and bool(value.strip())
        and all(32 <= ord(c) <= 126 for c in value)
    )


def _extract_scopes_and_roles(claims: dict[str, Any]) -> tuple[tuple[str, ...], tuple[str, ...]]:
    scopes_list: list[str] = []
    seen_scopes: set[str] = set()

    for key in ("scp", "scope"):
        if key not in claims or claims[key] is None:
            continue
        raw_val = claims[key]
        if isinstance(raw_val, str):
            items = [part for part in raw_val.split(" ") if part]
        elif key == "scp" and isinstance(raw_val, list):
            if not all(isinstance(item, str) for item in raw_val):
                raise OAuthUnauthorizedError()
            items = [item for item in raw_val if item]
        else:
            raise OAuthUnauthorizedError()
        for item in items:
            if item not in seen_scopes:
                seen_scopes.add(item)
                scopes_list.append(item)

    roles_list: list[str] = []
    seen_roles: set[str] = set()
    if "roles" in claims and claims["roles"] is not None:
        raw_roles = claims["roles"]
        if not isinstance(raw_roles, list) or not all(isinstance(r, str) for r in raw_roles):
            raise OAuthUnauthorizedError()
        for role in raw_roles:
            if role and role not in seen_roles:
                seen_roles.add(role)
                roles_list.append(role)

    return tuple(scopes_list), tuple(roles_list)


def _parse_jwks_keys(jwks_doc: dict[str, Any]) -> dict[str, RSAPublicKey]:
    raw_keys = jwks_doc.get("keys")
    if not isinstance(raw_keys, list) or not 1 <= len(raw_keys) <= MAX_JWKS_KEYS:
        raise ValueError("Invalid JWKS keys list")

    parsed: dict[str, RSAPublicKey] = {}
    for entry in raw_keys:
        if not isinstance(entry, dict):
            continue
        if entry.get("kty") != "RSA":
            continue
        use = entry.get("use")
        if use is not None and use != "sig":
            continue
        key_ops = entry.get("key_ops")
        if key_ops is not None:
            if not isinstance(key_ops, list) or "verify" not in key_ops:
                continue
        alg = entry.get("alg")
        if alg is not None and alg not in ALLOWED_ALGS:
            continue
        kid = entry.get("kid")
        if not isinstance(kid, str) or not _KID_RE.fullmatch(kid):
            continue
        n_val = entry.get("n")
        e_val = entry.get("e")
        if not isinstance(n_val, str) or not n_val or not isinstance(e_val, str) or not e_val:
            continue
        if kid in parsed:
            raise ValueError("Duplicate kid in JWKS")
        try:
            public_jwk = {"kty": "RSA", "n": n_val, "e": e_val}
            key = RSAAlgorithm.from_jwk(json.dumps(public_jwk))
        except Exception as exc:
            raise ValueError("Invalid RSA JWK") from exc
        if not isinstance(key, RSAPublicKey) or key.key_size < MIN_RSA_KEY_BITS:
            continue
        parsed[kid] = key

    if not parsed:
        raise ValueError("No usable RS256 verification keys in JWKS")
    return parsed


class OAuthValidator:
    """Generic OAuth 2.0 / OIDC Resource-Server RS256 JWT validator."""

    def __init__(
        self,
        config: Config,
        *,
        http_client: httpx.AsyncClient | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        jwks_ttl_s: float = DEFAULT_JWKS_TTL_S,
        unknown_kid_cooldown_s: float = DEFAULT_UNKNOWN_KID_COOLDOWN_S,
        leeway_s: int = DEFAULT_LEEWAY_S,
        connect_timeout_s: float = DEFAULT_CONNECT_TIMEOUT_S,
        read_timeout_s: float = DEFAULT_READ_TIMEOUT_S,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if not config.oauth_enabled:
            raise ValueError("OAuth is not enabled in configuration")
        if jwks_ttl_s <= 0 or unknown_kid_cooldown_s < 0 or leeway_s < 0:
            raise ValueError("Invalid OAuthValidator timing parameters")
        self._config = config
        self._allowed_issuers: frozenset[str] = frozenset(config.oauth_issuers)
        self._allowed_audiences: tuple[str, ...] = config.oauth_audiences
        self._required_scopes: frozenset[str] = frozenset(config.oauth_required_scopes)
        self._allowed_tenants: frozenset[str] = frozenset(config.oauth_allowed_tenant_ids)
        self._allowed_client_ids: frozenset[str] = frozenset(config.oauth_allowed_client_ids)
        self._entra_issuer_tenants: dict[str, str] = {}
        for issuer in config.oauth_issuers:
            entra_tid = extract_entra_tenant_id(issuer)
            if entra_tid is not None:
                self._entra_issuer_tenants[issuer] = entra_tid

        self._jwks_ttl_s = jwks_ttl_s
        self._unknown_kid_cooldown_s = unknown_kid_cooldown_s
        self._leeway_s = leeway_s
        self._clock = clock
        self._locks: dict[str, asyncio.Lock] = {
            issuer: asyncio.Lock() for issuer in config.oauth_issuers
        }
        self._cache: dict[str, _IssuerJWKSCache] = {}

        if http_client is not None:
            self._client = http_client
            self._owns_client = False
        else:
            timeout = httpx.Timeout(
                connect=connect_timeout_s,
                read=read_timeout_s,
                write=read_timeout_s,
                pool=read_timeout_s,
            )
            self._client = httpx.AsyncClient(
                verify=True,
                follow_redirects=False,
                timeout=timeout,
                transport=transport,
            )
            self._owns_client = True

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    async def _fetch_json_bounded(
        self, url: str, max_bytes: int, *, allow_not_found: bool = False
    ) -> dict[str, Any]:
        try:
            _validate_https_endpoint_url(url)
        except ValueError as exc:
            raise _FetchError("Invalid URL") from exc

        try:
            async with self._client.stream(
                "GET",
                url,
                headers={"Accept": "application/json"},
                follow_redirects=False,
            ) as response:
                if allow_not_found and response.status_code == 404:
                    raise _DiscoveryNotFoundError()
                if response.status_code != 200:
                    raise _FetchError("Unexpected status code")
                content_length = response.headers.get("content-length")
                if content_length is not None:
                    cl_clean = content_length.strip()
                    if not _DIGITS_RE.fullmatch(cl_clean) or int(cl_clean) > max_bytes:
                        raise _FetchError("Response exceeds size limit")
                buf = bytearray()
                async for chunk in response.aiter_bytes():
                    if len(buf) + len(chunk) > max_bytes:
                        raise _FetchError("Response exceeds size limit")
                    buf.extend(chunk)
        except _DiscoveryNotFoundError:
            raise
        except _FetchError:
            raise
        except Exception as exc:
            raise _FetchError("HTTP fetch failed") from exc

        try:
            return _parse_strict_json_object(bytes(buf))
        except ValueError as exc:
            raise _FetchError("Invalid JSON response") from exc

    async def _fetch_issuer_jwks(self, issuer: str) -> dict[str, RSAPublicKey]:
        metadata: dict[str, Any] | None = None
        for discovery_url in _discovery_urls_for_issuer(issuer):
            try:
                metadata = await self._fetch_json_bounded(
                    discovery_url, MAX_DISCOVERY_BYTES, allow_not_found=True
                )
                break
            except _DiscoveryNotFoundError:
                continue
        if metadata is None:
            raise _FetchError("Discovery metadata not found")

        meta_issuer = metadata.get("issuer")
        if not isinstance(meta_issuer, str) or meta_issuer != issuer:
            raise _FetchError("Discovery issuer mismatch")

        jwks_uri = metadata.get("jwks_uri")
        if not isinstance(jwks_uri, str):
            raise _FetchError("Missing jwks_uri")
        try:
            _validate_https_endpoint_url(jwks_uri)
        except ValueError as exc:
            raise _FetchError("Invalid jwks_uri") from exc

        jwks_doc = await self._fetch_json_bounded(jwks_uri, MAX_JWKS_BYTES)
        try:
            return _parse_jwks_keys(jwks_doc)
        except ValueError as exc:
            raise _FetchError("Invalid JWKS payload") from exc

    async def _get_signing_key(self, issuer: str, kid: str) -> RSAPublicKey:
        now = self._clock()
        entry = self._cache.get(issuer)
        if entry is not None and now < entry.expires_at and kid in entry.keys:
            return entry.keys[kid]

        lock = self._locks.get(issuer)
        if lock is None:
            raise OAuthUnauthorizedError()

        async with lock:
            now = self._clock()
            entry = self._cache.get(issuer)
            if entry is not None and now < entry.expires_at:
                if kid in entry.keys:
                    return entry.keys[kid]
                # Unknown kid against a non-expired cache: enforce per-issuer refresh cooldown.
                if now - entry.last_unknown_kid_refresh_at < self._unknown_kid_cooldown_s:
                    log_event("oauth_jwks_refresh_throttled", issuer=issuer)
                    raise OAuthUnauthorizedError()
                entry.last_unknown_kid_refresh_at = now
                try:
                    new_keys = await self._fetch_issuer_jwks(issuer)
                except _FetchError:
                    log_event("oauth_jwks_fetch_failed", issuer=issuer)
                    raise OAuthUnauthorizedError() from None
                self._cache[issuer] = _IssuerJWKSCache(
                    keys=new_keys,
                    expires_at=now + self._jwks_ttl_s,
                    last_unknown_kid_refresh_at=now,
                )
                key = new_keys.get(kid)
                if key is None:
                    raise OAuthUnauthorizedError()
                return key

            # Missing or expired cache: fail closed if fetch fails (never serve expired keys).
            if entry is not None:
                del self._cache[issuer]
            try:
                new_keys = await self._fetch_issuer_jwks(issuer)
            except _FetchError:
                log_event("oauth_jwks_fetch_failed", issuer=issuer)
                raise OAuthUnauthorizedError() from None
            key = new_keys.get(kid)
            self._cache[issuer] = _IssuerJWKSCache(
                keys=new_keys,
                expires_at=now + self._jwks_ttl_s,
                last_unknown_kid_refresh_at=float("-inf") if key is not None else now,
            )
            if key is None:
                raise OAuthUnauthorizedError()
            return key

    def _precheck_token(self, token: str) -> tuple[str, str]:
        if (
            not isinstance(token, str)
            or not token
            or not token.isascii()
            or len(token) > MAX_TOKEN_BYTES
            or any(c.isspace() or ord(c) < 33 or ord(c) > 126 for c in token)
        ):
            raise OAuthUnauthorizedError()

        segments = token.split(".")
        if len(segments) != 3:
            raise OAuthUnauthorizedError()

        try:
            header_bytes = _b64url_decode(segments[0])
            payload_bytes = _b64url_decode(segments[1])
            _b64url_decode(segments[2])
            header = _parse_strict_json_object(header_bytes)
            raw_payload = _parse_strict_json_object(payload_bytes)
        except ValueError as exc:
            raise OAuthUnauthorizedError() from exc

        if FORBIDDEN_HEADER_PARAMS.intersection(header.keys()):
            raise OAuthUnauthorizedError()

        alg = header.get("alg")
        if not isinstance(alg, str) or alg not in ALLOWED_ALGS:
            raise OAuthUnauthorizedError()

        kid = header.get("kid")
        if not isinstance(kid, str) or not _KID_RE.fullmatch(kid):
            raise OAuthUnauthorizedError()

        typ = header.get("typ")
        if typ is not None:
            if not isinstance(typ, str) or typ.lower() == "id+jwt":
                raise OAuthUnauthorizedError()

        iss = raw_payload.get("iss")
        if not isinstance(iss, str) or iss not in self._allowed_issuers:
            raise OAuthUnauthorizedError()

        for ts_claim in ("exp", "nbf"):
            ts_val = raw_payload.get(ts_claim)
            if isinstance(ts_val, bool) or not isinstance(ts_val, (int, float)):
                raise OAuthUnauthorizedError()

        return iss, kid

    async def validate_token(self, token: str) -> AuthPrincipal:
        iss, kid = self._precheck_token(token)
        signing_key = await self._get_signing_key(iss, kid)

        try:
            claims = jwt.decode(
                token,
                key=signing_key,
                algorithms=["RS256"],
                audience=list(self._allowed_audiences),
                issuer=iss,
                leeway=self._leeway_s,
                options={
                    "require": ["exp", "nbf", "iss", "aud"],
                    "verify_signature": True,
                    "verify_exp": True,
                    "verify_nbf": True,
                    "verify_iss": True,
                    "verify_aud": True,
                },
            )
        except (InvalidTokenError, ValueError, TypeError) as exc:
            raise OAuthUnauthorizedError() from exc

        if not isinstance(claims, dict):
            raise OAuthUnauthorizedError()

        # Reject ID-token specific claims.
        if "at_hash" in claims or "c_hash" in claims:
            raise OAuthUnauthorizedError()

        # Verify issuer exact membership post-signature.
        verified_iss = claims.get("iss")
        if not isinstance(verified_iss, str) or verified_iss != iss or verified_iss not in self._allowed_issuers:
            raise OAuthUnauthorizedError()

        # Require non-empty subject.
        sub = claims.get("sub")
        if not _is_valid_claim_str(sub):
            raise OAuthUnauthorizedError()

        oid_raw = claims.get("oid")
        oid: str | None = None
        if oid_raw is not None:
            if not _is_valid_claim_str(oid_raw):
                raise OAuthUnauthorizedError()
            oid = oid_raw

        # Enforce tenant binding for Entra issuers (and any configured tenant restriction).
        tid_raw = claims.get("tid")
        tid: str | None = None
        if tid_raw is not None:
            if not _is_valid_claim_str(tid_raw, max_len=128):
                raise OAuthUnauthorizedError()
            tid = tid_raw

        expected_entra_tid = self._entra_issuer_tenants.get(verified_iss)
        if expected_entra_tid is not None:
            if tid is None or tid not in self._allowed_tenants or tid != expected_entra_tid:
                raise OAuthUnauthorizedError()
        elif self._allowed_tenants and tid is not None and tid not in self._allowed_tenants:
            raise OAuthUnauthorizedError()

        # Validate optional azp / appid client identity.
        azp_raw = claims.get("azp")
        appid_raw = claims.get("appid")
        azp: str | None = None
        appid: str | None = None
        if azp_raw is not None:
            if not _is_valid_claim_str(azp_raw):
                raise OAuthUnauthorizedError()
            azp = azp_raw
        if appid_raw is not None:
            if not _is_valid_claim_str(appid_raw):
                raise OAuthUnauthorizedError()
            appid = appid_raw
        if azp is not None and appid is not None and azp != appid:
            raise OAuthUnauthorizedError()
        client_id = azp or appid

        if self._allowed_client_ids:
            if client_id is None or client_id not in self._allowed_client_ids:
                raise OAuthForbiddenError(code="insufficient_scope", message="Forbidden")

        # Enforce exact scope / role membership (never substring or mutable identity claims).
        scopes, roles = _extract_scopes_and_roles(claims)
        granted = set(scopes) | set(roles)
        if not self._required_scopes.issubset(granted):
            raise OAuthForbiddenError(code="insufficient_scope", message="Forbidden")

        return AuthPrincipal(
            auth_mode="oauth",
            iss=verified_iss,
            sub=sub,
            oid=oid,
            tid=tid,
            client_id=client_id,
            scopes=scopes,
            roles=roles,
        )
