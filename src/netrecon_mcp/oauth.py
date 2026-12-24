"""OAuth 2.0 / OIDC Resource-Server RS256 JWT validator and bounded JWKS cache."""
import asyncio
import base64
import binascii
import ipaddress
import json
import re
import ssl
import threading
import time
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any, Literal
from urllib.parse import urlsplit

import httpcore
import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from jwt.algorithms import RSAAlgorithm
from jwt.exceptions import InvalidTokenError

from .config import Config, _authority, extract_entra_tenant_id
from .sanitize import log_event
from .targets import (
    PinnedTarget,
    TargetDeniedError,
    TargetResolutionError,
    TargetValidationError,
    check_ip_allowed,
    resolve_and_pin_target,
    validate_ip_literal,
)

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
DEFAULT_FAILURE_COOLDOWN_S = 30.0
DEFAULT_FETCH_DEADLINE_S = 5.0
DEFAULT_LEEWAY_S = 60
DEFAULT_CONNECT_TIMEOUT_S = 3.0
DEFAULT_READ_TIMEOUT_S = 5.0

_OAUTH_DNS_EXECUTOR = ThreadPoolExecutor(max_workers=4, thread_name_prefix="oauth-dns")
_OAUTH_DNS_SLOTS = threading.BoundedSemaphore(4)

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

    def __init__(
        self,
        code: str = "insufficient_scope",
        message: str = "Forbidden",
        *,
        principal: AuthPrincipal | None = None,
    ) -> None:
        self.code = code
        self.message = message
        self.principal = principal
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
    hostname = (parsed.hostname or "").lower()
    if not hostname or hostname == "localhost" or hostname.endswith(".localhost"):
        raise ValueError("Localhost endpoint is not allowed")
    try:
        ip = validate_ip_literal(hostname)
    except TargetValidationError:
        pass
    else:
        try:
            check_ip_allowed(ip)
        except TargetDeniedError as exc:
            raise ValueError("Endpoint IP address is self-protected") from exc
    return url


def _build_tls_context() -> ssl.SSLContext:
    """Create default TLS verification context honoring SSL_CERT_FILE and SSL_CERT_DIR."""
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


async def _resolve_and_pin_host(
    host: str,
    *,
    resolver: Callable[[str], Sequence[str]] | None = None,
    timeout_s: float = DEFAULT_CONNECT_TIMEOUT_S,
) -> PinnedTarget:
    """Resolve host, enforce fixed self-protection on every answer, and return a pinned IP."""
    lookup_host = host
    if host.startswith("[") and host.endswith("]"):
        try:
            inner_ip = validate_ip_literal(host[1:-1])
        except TargetValidationError as exc:
            raise httpcore.ConnectError("Invalid host literal") from exc
        if not isinstance(inner_ip, ipaddress.IPv6Address):
            raise httpcore.ConnectError("Invalid IPv6 host literal")
        lookup_host = str(inner_ip)

    try:
        validate_ip_literal(lookup_host)
    except TargetValidationError:
        pass
    else:
        try:
            return resolve_and_pin_target(lookup_host, allowed_cidrs=(), resolver=resolver)
        except (TargetDeniedError, TargetValidationError, TargetResolutionError) as exc:
            raise httpcore.ConnectError("Destination IP denied") from exc

    if lookup_host.lower() == "localhost" or lookup_host.lower().endswith(".localhost"):
        raise httpcore.ConnectError("Destination host denied")

    if not _OAUTH_DNS_SLOTS.acquire(blocking=False):
        raise httpcore.ConnectError("DNS resolver busy")
    try:
        future = _OAUTH_DNS_EXECUTOR.submit(
            resolve_and_pin_target,
            lookup_host,
            (),
            resolver,
        )
    except BaseException:
        _OAUTH_DNS_SLOTS.release()
        raise
    future.add_done_callback(lambda _: _OAUTH_DNS_SLOTS.release())
    try:
        return await asyncio.wait_for(asyncio.wrap_future(future), timeout=timeout_s)
    except TimeoutError as exc:
        raise httpcore.ConnectTimeout("DNS resolution timed out") from exc
    except (TargetDeniedError, TargetValidationError, TargetResolutionError) as exc:
        raise httpcore.ConnectError("Destination host denied or unresolved") from exc


class _PinnedAsyncStream(httpcore.AsyncNetworkStream):
    """Fallback stdlib asyncio stream supporting pinned TCP connect and hostname-verified TLS."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self._reader = reader
        self._writer = writer

    async def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        try:
            coro = self._reader.read(max_bytes)
            if timeout is not None:
                return await asyncio.wait_for(coro, timeout=timeout)
            return await coro
        except TimeoutError as exc:
            raise httpcore.ReadTimeout("Read timed out") from exc
        except OSError as exc:
            raise httpcore.ReadError("Read failed") from exc

    async def write(self, buffer: bytes, timeout: float | None = None) -> None:
        if not buffer:
            return
        try:
            self._writer.write(buffer)
            coro = self._writer.drain()
            if timeout is not None:
                await asyncio.wait_for(coro, timeout=timeout)
            else:
                await coro
        except TimeoutError as exc:
            raise httpcore.WriteTimeout("Write timed out") from exc
        except OSError as exc:
            raise httpcore.WriteError("Write failed") from exc

    async def aclose(self) -> None:
        try:
            self._writer.close()
            await self._writer.wait_closed()
        except OSError:
            pass

    async def start_tls(
        self,
        ssl_context: ssl.SSLContext,
        server_hostname: str | None = None,
        timeout: float | None = None,
    ) -> httpcore.AsyncNetworkStream:
        try:
            coro = self._writer.start_tls(
                ssl_context,
                server_hostname=server_hostname,
                ssl_handshake_timeout=timeout,
            )
            if timeout is not None:
                await asyncio.wait_for(coro, timeout=timeout)
            else:
                await coro
            return self
        except TimeoutError as exc:
            await self.aclose()
            raise httpcore.ConnectTimeout("TLS handshake timed out") from exc
        except (OSError, ssl.SSLError) as exc:
            await self.aclose()
            raise httpcore.ConnectError("TLS handshake failed") from exc

    def get_extra_info(self, info: str) -> Any:
        if info == "is_readable":
            return False
        if info == "client_addr":
            return self._writer.get_extra_info("sockname")
        if info == "server_addr":
            return self._writer.get_extra_info("peername")
        return self._writer.get_extra_info(info)


class _PinnedAsyncNetworkBackend(httpcore.AsyncNetworkBackend):
    """Network backend that validates all DNS answers against self-protection and pins TCP to the validated IP."""

    def __init__(
        self,
        *,
        inner: httpcore.AsyncNetworkBackend | None = None,
        resolver: Callable[[str], Sequence[str]] | None = None,
        default_timeout_s: float = DEFAULT_CONNECT_TIMEOUT_S,
    ) -> None:
        self._inner = inner
        self._resolver = resolver
        self._default_timeout_s = default_timeout_s

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> httpcore.AsyncNetworkStream:
        effective_timeout = (
            self._default_timeout_s if timeout is None else max(0.05, float(timeout))
        )
        pinned = await _resolve_and_pin_host(
            host,
            resolver=self._resolver,
            timeout_s=effective_timeout,
        )
        if self._inner is not None:
            if socket_options is not None:
                return await self._inner.connect_tcp(
                    host=pinned.pinned_ip,
                    port=port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            return await self._inner.connect_tcp(
                host=pinned.pinned_ip,
                port=port,
                timeout=timeout,
                local_address=local_address,
            )
        try:
            coro = asyncio.open_connection(
                host=pinned.pinned_ip,
                port=port,
                family=pinned.family,
                local_addr=(local_address, 0) if local_address is not None else None,
            )
            reader, writer = await asyncio.wait_for(coro, timeout=effective_timeout)
            return _PinnedAsyncStream(reader, writer)
        except TimeoutError as exc:
            raise httpcore.ConnectTimeout("TCP connect timed out") from exc
        except OSError as exc:
            raise httpcore.ConnectError("TCP connect failed") from exc

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Any = None,
    ) -> httpcore.AsyncNetworkStream:
        raise httpcore.ConnectError("Unix sockets are not permitted")

    async def sleep(self, seconds: float) -> None:
        if self._inner is not None:
            await self._inner.sleep(seconds)
        else:
            await asyncio.sleep(seconds)


class _PinnedAsyncHTTPTransport(httpx.AsyncHTTPTransport):
    """HTTP transport enforcing fixed self-protection IP pinning while preserving hostname TLS SNI."""

    def __init__(
        self,
        *,
        ssl_context: ssl.SSLContext,
        resolver: Callable[[str], Sequence[str]] | None = None,
        connect_timeout_s: float = DEFAULT_CONNECT_TIMEOUT_S,
        inner_backend: httpcore.AsyncNetworkBackend | None = None,
    ) -> None:
        super().__init__(
            verify=ssl_context,
            http1=True,
            http2=False,
            limits=httpx.Limits(max_connections=4, max_keepalive_connections=0),
            trust_env=False,
        )
        base_backend = (
            inner_backend
            if inner_backend is not None
            else getattr(self._pool, "_network_backend", None)
        )
        self._ssl_context = ssl_context
        self._network_backend = _PinnedAsyncNetworkBackend(
            inner=base_backend,
            resolver=resolver,
            default_timeout_s=connect_timeout_s,
        )
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=ssl_context,
            max_connections=4,
            max_keepalive_connections=0,
            http1=True,
            http2=False,
            network_backend=self._network_backend,
        )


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
        resolver: Callable[[str], Sequence[str]] | None = None,
        jwks_ttl_s: float = DEFAULT_JWKS_TTL_S,
        unknown_kid_cooldown_s: float = DEFAULT_UNKNOWN_KID_COOLDOWN_S,
        failure_cooldown_s: float = DEFAULT_FAILURE_COOLDOWN_S,
        fetch_deadline_s: float = DEFAULT_FETCH_DEADLINE_S,
        leeway_s: int = DEFAULT_LEEWAY_S,
        connect_timeout_s: float = DEFAULT_CONNECT_TIMEOUT_S,
        read_timeout_s: float = DEFAULT_READ_TIMEOUT_S,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if not config.oauth_enabled:
            raise ValueError("OAuth is not enabled in configuration")
        if (
            jwks_ttl_s <= 0
            or unknown_kid_cooldown_s < 0
            or failure_cooldown_s < 0
            or fetch_deadline_s <= 0
            or leeway_s < 0
        ):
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

        self._resolver = resolver
        self._jwks_ttl_s = jwks_ttl_s
        self._unknown_kid_cooldown_s = unknown_kid_cooldown_s
        self._failure_cooldown_s = failure_cooldown_s
        self._fetch_deadline_s = fetch_deadline_s
        self._connect_timeout_s = connect_timeout_s
        self._leeway_s = leeway_s
        self._clock = clock
        self._locks: dict[str, asyncio.Lock] = {
            issuer: asyncio.Lock() for issuer in config.oauth_issuers
        }
        self._cache: dict[str, _IssuerJWKSCache] = {}
        self._issuer_failure_until: dict[str, float] = {}
        self._ssl_context: ssl.SSLContext | None = None

        if http_client is not None:
            self._client = http_client
            self._owns_client = False
            self._uses_pinned_transport = False
        else:
            timeout = httpx.Timeout(
                connect=connect_timeout_s,
                read=read_timeout_s,
                write=read_timeout_s,
                pool=read_timeout_s,
            )
            ssl_context = _build_tls_context()
            self._ssl_context = ssl_context
            if transport is None:
                resolved_transport: httpx.AsyncBaseTransport = _PinnedAsyncHTTPTransport(
                    ssl_context=ssl_context,
                    resolver=resolver,
                    connect_timeout_s=connect_timeout_s,
                )
                self._uses_pinned_transport = True
            else:
                resolved_transport = transport
                self._uses_pinned_transport = isinstance(transport, _PinnedAsyncHTTPTransport)
            self._client = httpx.AsyncClient(
                verify=ssl_context,
                follow_redirects=False,
                timeout=timeout,
                transport=resolved_transport,
                trust_env=False,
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

        if self._resolver is not None and not self._uses_pinned_transport:
            parsed = urlsplit(url)
            host = parsed.hostname or ""
            try:
                await _resolve_and_pin_host(
                    host,
                    resolver=self._resolver,
                    timeout_s=self._connect_timeout_s,
                )
            except (httpcore.ConnectError, httpcore.ConnectTimeout) as exc:
                raise _FetchError("Destination host denied or unresolved") from exc

        try:
            async with self._client.stream(
                "GET",
                url,
                headers={
                    "Accept": "application/json",
                    "Accept-Encoding": "identity",
                },
                follow_redirects=False,
            ) as response:
                if allow_not_found and response.status_code == 404:
                    raise _DiscoveryNotFoundError()
                if response.status_code != 200:
                    raise _FetchError("Unexpected status code")
                if hasattr(response.headers, "get_list"):
                    raw_encodings = response.headers.get_list("content-encoding")
                else:
                    raw_ce = response.headers.get("content-encoding")
                    raw_encodings = [raw_ce] if raw_ce is not None else []
                for raw_ce in raw_encodings:
                    if not isinstance(raw_ce, str):
                        raise _FetchError("Invalid Content-Encoding header")
                    ce_clean = raw_ce.strip().lower()
                    if ce_clean not in ("", "identity"):
                        raise _FetchError("Compressed response encoding not allowed")
                content_length = response.headers.get("content-length")
                if content_length is not None:
                    cl_clean = content_length.strip()
                    if not _DIGITS_RE.fullmatch(cl_clean) or int(cl_clean) > max_bytes:
                        raise _FetchError("Response exceeds size limit")
                buf = bytearray()
                if response.is_stream_consumed:
                    # MockTransport can return a response constructed with buffered content.
                    # Real streaming responses are consumed only through aiter_raw below.
                    content = response.content
                    if len(content) > max_bytes:
                        raise _FetchError("Response exceeds size limit")
                    buf.extend(content)
                else:
                    async for chunk in response.aiter_raw():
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

        # Fast-fail before acquiring the per-issuer lock when cache is empty/expired
        # and the issuer is in its failure backoff cooldown window.
        if (entry is None or now >= entry.expires_at) and now < self._issuer_failure_until.get(
            issuer, float("-inf")
        ):
            log_event("oauth_jwks_failure_backoff", issuer=issuer)
            raise OAuthUnauthorizedError()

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
                if (
                    now - entry.last_unknown_kid_refresh_at < self._unknown_kid_cooldown_s
                    or now < self._issuer_failure_until.get(issuer, float("-inf"))
                ):
                    log_event("oauth_jwks_refresh_throttled", issuer=issuer)
                    raise OAuthUnauthorizedError()
                entry.last_unknown_kid_refresh_at = now
                try:
                    new_keys = await asyncio.wait_for(
                        self._fetch_issuer_jwks(issuer),
                        timeout=self._fetch_deadline_s,
                    )
                except (_FetchError, TimeoutError):
                    self._issuer_failure_until[issuer] = self._clock() + self._failure_cooldown_s
                    log_event("oauth_jwks_fetch_failed", issuer=issuer)
                    raise OAuthUnauthorizedError() from None
                self._issuer_failure_until.pop(issuer, None)
                fetched_at = self._clock()
                self._cache[issuer] = _IssuerJWKSCache(
                    keys=new_keys,
                    expires_at=fetched_at + self._jwks_ttl_s,
                    last_unknown_kid_refresh_at=fetched_at,
                )
                key = new_keys.get(kid)
                if key is None:
                    raise OAuthUnauthorizedError()
                return key

            # Missing or expired cache: fail closed immediately during failure backoff cooldown.
            if entry is not None:
                del self._cache[issuer]
            if now < self._issuer_failure_until.get(issuer, float("-inf")):
                log_event("oauth_jwks_failure_backoff", issuer=issuer)
                raise OAuthUnauthorizedError()
            try:
                new_keys = await asyncio.wait_for(
                    self._fetch_issuer_jwks(issuer),
                    timeout=self._fetch_deadline_s,
                )
            except (_FetchError, TimeoutError):
                self._issuer_failure_until[issuer] = self._clock() + self._failure_cooldown_s
                log_event("oauth_jwks_fetch_failed", issuer=issuer)
                raise OAuthUnauthorizedError() from None
            self._issuer_failure_until.pop(issuer, None)
            fetched_at = self._clock()
            key = new_keys.get(kid)
            self._cache[issuer] = _IssuerJWKSCache(
                keys=new_keys,
                expires_at=fetched_at + self._jwks_ttl_s,
                last_unknown_kid_refresh_at=float("-inf") if key is not None else fetched_at,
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

        # Enforce tenant binding whenever allowed_tenant_ids is configured (for ALL issuers)
        # and exact issuer-URL tenant binding for Entra issuers.
        tid_raw = claims.get("tid")
        tid: str | None = None
        if tid_raw is not None:
            if not _is_valid_claim_str(tid_raw, max_len=128):
                raise OAuthUnauthorizedError()
            tid = tid_raw

        if self._allowed_tenants and (tid is None or tid not in self._allowed_tenants):
            raise OAuthUnauthorizedError()

        expected_entra_tid = self._entra_issuer_tenants.get(verified_iss)
        if expected_entra_tid is not None and tid != expected_entra_tid:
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

        # Extract scopes/roles before authorization checks so malformed claims return 401
        # and verified principal attribution is available for 403 audit logs.
        scopes, roles = _extract_scopes_and_roles(claims)
        principal = AuthPrincipal(
            auth_mode="oauth",
            iss=verified_iss,
            sub=sub,
            oid=oid,
            tid=tid,
            client_id=client_id,
            scopes=scopes,
            roles=roles,
        )

        if self._allowed_client_ids:
            if client_id is None or client_id not in self._allowed_client_ids:
                raise OAuthForbiddenError(
                    code="insufficient_scope",
                    message="Forbidden",
                    principal=principal,
                )

        # Enforce exact scope / role membership (never substring or mutable identity claims).
        granted = set(scopes) | set(roles)
        if not self._required_scopes.issubset(granted):
            raise OAuthForbiddenError(
                code="insufficient_scope",
                message="Forbidden",
                principal=principal,
            )

        return principal
