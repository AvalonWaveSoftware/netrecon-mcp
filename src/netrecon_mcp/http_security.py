"""Pure ASGI request security layer."""
import asyncio
import hashlib
import hmac
import ipaddress
import json
import logging
import secrets
import time
from collections import deque
from collections.abc import Sequence
from contextvars import ContextVar, Token
from dataclasses import dataclass
from typing import Any

from . import sanitize
from .config import Config, ConfigError
from .oauth import (
    MAX_TOKEN_BYTES,
    AuthPrincipal,
    OAuthForbiddenError,
    OAuthUnauthorizedError,
    OAuthValidator,
)
from .sanitize import log_event
from .targets import TargetValidationError, validate_ip_literal

logger = logging.getLogger(__name__)

MAX_FORWARDED_HOPS = 16
METADATA_PATH = "/.well-known/oauth-protected-resource"


@dataclass(frozen=True)
class RequestContext:
    principal: AuthPrincipal
    request_id: str
    client_ip: str


REQUEST_CONTEXT: ContextVar[RequestContext | None] = ContextVar(
    "netrecon_request_context", default=None
)


def get_request_context() -> RequestContext | None:
    return REQUEST_CONTEXT.get()


def set_request_context(
    principal: AuthPrincipal, request_id: str, client_ip: str
) -> tuple[Token[RequestContext | None], Any]:
    ctx = RequestContext(principal=principal, request_id=request_id, client_ip=client_ip)
    token = REQUEST_CONTEXT.set(ctx)
    try:
        sanitize_token = sanitize.set_request_context(
            request_id=request_id,
            auth_mode=principal.auth_mode,
            client_ip=client_ip,
            principal={
                key: getattr(principal, key) for key in ("iss", "sub", "oid", "tid", "client_id")
            },
        )
    except BaseException:
        REQUEST_CONTEXT.reset(token)
        raise
    return token, sanitize_token


def reset_request_context(tokens: tuple[Token[RequestContext | None], Any]) -> None:
    token, sanitize_token = tokens
    REQUEST_CONTEXT.reset(token)
    sanitize.reset_request_context(sanitize_token)


class _BadForwardedHeaderError(ValueError):
    pass


def _rate_limit_key(client_host: str) -> str:
    try:
        ip = ipaddress.ip_address(client_host)
    except ValueError:
        return client_host
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return str(ip.ipv4_mapped)
        if ip.is_loopback:
            return str(ip)
        return str(ipaddress.IPv6Network((ip, 64), strict=False))
    return client_host


def _is_trusted_proxy(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    trusted_proxies: Sequence[ipaddress.IPv4Network | ipaddress.IPv6Network],
) -> bool:
    if not trusted_proxies:
        return False
    candidates: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = [ip]
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        candidates.append(ip.ipv4_mapped)
    for candidate in candidates:
        for net in trusted_proxies:
            if candidate.version == net.version and candidate in net:
                return True
    return False


def _resolve_client_ip(
    direct_peer: str,
    headers: Sequence[tuple[bytes, bytes]],
    trusted_proxies: Sequence[ipaddress.IPv4Network | ipaddress.IPv6Network],
) -> str:
    if not trusted_proxies:
        return direct_peer
    try:
        peer_ip = ipaddress.ip_address(direct_peer)
    except ValueError:
        return direct_peer
    if not _is_trusted_proxy(peer_ip, trusted_proxies):
        return direct_peer

    xff_headers = [v for k, v in headers if k.lower() == b"x-forwarded-for"]
    if not xff_headers:
        return direct_peer
    if len(xff_headers) > 1:
        raise _BadForwardedHeaderError("Duplicate X-Forwarded-For header")

    raw_bytes = xff_headers[0]
    if any(b < 32 or b >= 127 for b in raw_bytes):
        raise _BadForwardedHeaderError("Invalid bytes in X-Forwarded-For")
    raw_val = raw_bytes.decode("ascii")
    parts = [part.strip(" ") for part in raw_val.split(",")]
    if not parts or len(parts) > MAX_FORWARDED_HOPS:
        raise _BadForwardedHeaderError("Invalid X-Forwarded-For hop count")

    parsed_ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for part in parts:
        if not part or any(c.isspace() for c in part):
            raise _BadForwardedHeaderError("Empty or whitespace IP in X-Forwarded-For")
        try:
            parsed_ips.append(validate_ip_literal(part))
        except TargetValidationError as exc:
            raise _BadForwardedHeaderError("Malformed IP in X-Forwarded-For") from exc

    resolved = parsed_ips[0]
    for hop in reversed(parsed_ips):
        if not _is_trusted_proxy(hop, trusted_proxies):
            resolved = hop
            break
    return str(resolved)


def _extract_bearer_credential(auth_headers: Sequence[bytes]) -> str | None:
    if len(auth_headers) != 1:
        return None
    raw = auth_headers[0]
    if not raw or len(raw) > MAX_TOKEN_BYTES:
        return None
    if any(b < 32 or b >= 127 for b in raw):
        return None
    val = raw.decode("ascii")
    if len(val) <= 7 or val[:7].lower() != "bearer ":
        return None
    credential = val[7:]
    if (
        not credential
        or len(credential) > MAX_TOKEN_BYTES
        or any(c.isspace() or ord(c) < 33 or ord(c) > 126 for c in credential)
    ):
        return None
    return credential


def _check_and_record_bucket(
    table: dict[str, deque[float]],
    key: str,
    now: float,
    limit: int,
    max_keys: int,
) -> str:
    bucket = table.get(key)
    if bucket is not None:
        while bucket and bucket[0] <= now - 60:
            bucket.popleft()
        if len(bucket) >= limit:
            return "rate_limited"
    else:
        if len(table) >= max_keys:
            for existing_key, existing_bucket in list(table.items()):
                while existing_bucket and existing_bucket[0] <= now - 60:
                    existing_bucket.popleft()
                if not existing_bucket:
                    del table[existing_key]
            if len(table) >= max_keys:
                return "table_full"
        bucket = deque()
        table[key] = bucket
    bucket.append(now)
    return "ok"


def _identity_rate_key(principal: AuthPrincipal) -> str:
    if principal.auth_mode == "bearer":
        return "bearer:static"
    subject = principal.oid or principal.sub or "unknown"
    issuer = principal.iss or "unknown"
    return f"oauth:{issuer}:{subject}"


class HttpSecurityMiddleware:
    def __init__(
        self,
        app: Any,
        config: Config,
        token_digest: bytes | None = None,
        *,
        oauth_validator: OAuthValidator | None = None,
        max_body_bytes: int = 65536,
        max_header_bytes: int = 16384,
        max_json_depth: int = 16,
        body_read_timeout_s: float = 10.0,
        request_timeout_s: float = 35.0,
        max_concurrent_requests: int = 8,
        global_rate_per_min: int = 30,
        identity_rate_per_min: int | None = None,
        discovery_rate_per_min: int = 30,
        failed_auth_per_min: int = 10,
        max_failed_auth_keys: int = 1024,
        max_identity_keys: int = 1024,
        max_discovery_keys: int = 1024,
    ):
        resolved_digest: bytes | None
        if token_digest is not None:
            if not isinstance(token_digest, bytes) or len(token_digest) != 32:
                raise ValueError("Invalid token digest")
            resolved_digest = token_digest
        elif config.static_token is not None:
            if (
                not isinstance(config.static_token, str)
                or not config.static_token
                or any(ord(c) <= 32 or ord(c) >= 127 for c in config.static_token)
            ):
                raise ValueError("Invalid static token")
            resolved_digest = hashlib.sha256(config.static_token.encode("ascii")).digest()
        else:
            resolved_digest = None

        resolved_validator: OAuthValidator | None = None
        owns_validator = False
        if config.oauth_enabled:
            if oauth_validator is not None:
                resolved_validator = oauth_validator
            else:
                resolved_validator = OAuthValidator(config)
                owns_validator = True

        if resolved_digest is None and resolved_validator is None:
            raise ConfigError("Authentication must be configured")

        self.app = app
        self.config = config
        self.token_digest = resolved_digest
        self.oauth_validator = resolved_validator
        self._owns_oauth_validator = owns_validator
        self.max_body_bytes = max_body_bytes
        self.max_header_bytes = max_header_bytes
        self.max_json_depth = max_json_depth
        self.body_timeout = body_read_timeout_s
        self.request_timeout = request_timeout_s
        self.max_concurrent = max_concurrent_requests
        self.global_rate = global_rate_per_min
        self.identity_rate = (
            identity_rate_per_min if identity_rate_per_min is not None else global_rate_per_min
        )
        self.discovery_rate = discovery_rate_per_min
        self.auth_rate = failed_auth_per_min
        self.max_auth_keys = max_failed_auth_keys
        self.max_identity_keys = max_identity_keys
        self.max_discovery_keys = max_discovery_keys
        self.active = 0
        self.requests: deque[float] = deque()
        self.failures: dict[str, deque[float]] = {}
        self.identity_requests: dict[str, deque[float]] = {}
        self.discovery_requests: dict[str, deque[float]] = {}

    def _www_authenticate_unauthorized(self) -> bytes:
        if self.config.oauth_enabled and self.config.public_origin is not None:
            return (
                f'Bearer resource_metadata="{self.config.public_origin}{METADATA_PATH}"'
            ).encode("ascii")
        return b"Bearer"

    def _www_authenticate_forbidden(self) -> bytes:
        if self.config.oauth_enabled and self.config.public_origin is not None:
            return (
                f'Bearer error="insufficient_scope", '
                f'resource_metadata="{self.config.public_origin}{METADATA_PATH}"'
            ).encode("ascii")
        return b'Bearer error="insufficient_scope"'

    def _protected_resource_metadata(self) -> bytes:
        doc = {
            "resource": f"{self.config.public_origin}/mcp",
            "authorization_servers": list(self.config.oauth_issuers),
            "scopes_supported": list(self.config.oauth_required_scopes),
            "bearer_methods_supported": ["header"],
        }
        return json.dumps(doc).encode("utf-8")

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] == "lifespan":
            try:
                await self.app(scope, receive, send)
            finally:
                if self._owns_oauth_validator and self.oauth_validator is not None:
                    await self.oauth_validator.aclose()
            return
        if scope["type"] != "http":
            return

        async def send_json(
            status: int,
            payload: bytes,
            headers: list[tuple[bytes, bytes]] | None = None,
        ) -> None:
            await send(
                {
                    "type": "http.response.start",
                    "status": status,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(payload)).encode("ascii")),
                        *(headers or []),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": payload})

        async def reject(
            status: int,
            message: str,
            headers: list[tuple[bytes, bytes]] | None = None,
        ) -> None:
            await send_json(status, json.dumps({"error": message}).encode("utf-8"), headers)

        retry = [(b"retry-after", b"60")]
        direct_peer = str((scope.get("client") or ("unknown",))[0])
        headers = scope.get("headers", [])
        raw_path = scope.get("raw_path")
        if raw_path is None:
            raw_path = scope.get("path", "").encode("utf-8", errors="replace")
        request_target_size = len(raw_path) + len(scope.get("query_string") or b"")
        if (
            len(headers) > 64
            or request_target_size + sum(len(k) + len(v) for k, v in headers)
            > self.max_header_bytes
        ):
            await reject(431, "Headers too large")
            return

        try:
            client_ip = _resolve_client_ip(direct_peer, headers, self.config.trusted_proxies)
        except _BadForwardedHeaderError:
            log_event(
                "proxy_header_denied",
                client=direct_peer,
                status=400,
                reason="invalid_x_forwarded_for",
            )
            await reject(400, "Invalid forwarded header")
            return

        def values(name: bytes) -> list[bytes]:
            return [v for k, v in headers if k.lower() == name]

        path = scope.get("path")
        now = time.monotonic()

        # Public RFC 9728 protected-resource metadata endpoint (OAuth-only, isolated rate bucket).
        if path == METADATA_PATH:
            if not self.config.oauth_enabled:
                await reject(404, "Not found")
                return
            hosts = values(b"host")
            if len(hosts) != 1:
                log_event("host_denied", client=client_ip, status=400, reason="invalid_host")
                await reject(400, "Invalid host")
                return
            if hosts[0].decode("latin-1").lower() not in self.config.allowed_hosts:
                log_event("host_denied", client=client_ip, status=403, reason="host_not_allowed")
                await reject(403, "Host denied")
                return
            origins = values(b"origin")
            if len(origins) > 1 or (
                origins and origins[0].decode("latin-1") not in self.config.allowed_origins
            ):
                log_event(
                    "origin_denied", client=client_ip, status=403, reason="origin_not_allowed"
                )
                await reject(403, "Origin denied")
                return
            if scope.get("query_string"):
                await reject(400, "Query string not allowed")
                return
            discovery_status = _check_and_record_bucket(
                self.discovery_requests,
                _rate_limit_key(client_ip),
                now,
                self.discovery_rate,
                self.max_discovery_keys,
            )
            if discovery_status == "rate_limited":
                log_event(
                    "rate_limited", client=client_ip, status=429, reason="discovery_rate_limit"
                )
                await reject(429, "Too many requests", retry)
                return
            if discovery_status == "table_full":
                log_event(
                    "rate_limited",
                    client=client_ip,
                    status=429,
                    reason="discovery_table_full",
                )
                await reject(429, "Too many requests", [(b"retry-after", b"10")])
                return
            if scope.get("method") != "GET":
                await reject(405, "Method not allowed", [(b"allow", b"GET")])
                return
            await send_json(
                200,
                self._protected_resource_metadata(),
                [(b"cache-control", b"no-store")],
            )
            return

        if self.active >= self.max_concurrent:
            log_event(
                "rate_limited", client=client_ip, status=429, reason="max_concurrent_requests"
            )
            await reject(429, "Too many requests", retry)
            return
        self.active += 1
        started = False
        try:
            hosts = values(b"host")
            if len(hosts) != 1:
                log_event("host_denied", client=client_ip, status=400, reason="invalid_host")
                await reject(400, "Invalid host")
                return
            if hosts[0].decode("latin-1").lower() not in self.config.allowed_hosts:
                log_event("host_denied", client=client_ip, status=403, reason="host_not_allowed")
                await reject(403, "Host denied")
                return
            origins = values(b"origin")
            if len(origins) > 1 or (
                origins and origins[0].decode("latin-1") not in self.config.allowed_origins
            ):
                log_event(
                    "origin_denied", client=client_ip, status=403, reason="origin_not_allowed"
                )
                await reject(403, "Origin denied")
                return
            if scope.get("query_string"):
                await reject(400, "Query string not allowed")
                return

            # Strict single Authorization header authentication before any path or method dispatch.
            credential = _extract_bearer_credential(values(b"authorization"))
            principal: AuthPrincipal | None = None
            if credential is not None:
                if self.token_digest is not None:
                    presented_digest = hashlib.sha256(credential.encode("ascii")).digest()
                    if hmac.compare_digest(presented_digest, self.token_digest):
                        principal = AuthPrincipal(auth_mode="bearer")
                if principal is None and self.oauth_validator is not None:
                    try:
                        principal = await self.oauth_validator.validate_token(credential)
                    except OAuthForbiddenError as exc:
                        forbidden_principal = exc.principal
                        log_event(
                            "auth_forbidden",
                            client=client_ip,
                            status=403,
                            reason=exc.code or "insufficient_scope",
                            auth_mode=(
                                forbidden_principal.auth_mode
                                if forbidden_principal is not None
                                else "oauth"
                            ),
                            iss=(
                                forbidden_principal.iss or ""
                                if forbidden_principal is not None
                                else ""
                            ),
                            sub=(
                                forbidden_principal.sub or ""
                                if forbidden_principal is not None
                                else ""
                            ),
                            oid=(
                                forbidden_principal.oid or ""
                                if forbidden_principal is not None
                                else ""
                            ),
                            tid=(
                                forbidden_principal.tid or ""
                                if forbidden_principal is not None
                                else ""
                            ),
                            client_id=(
                                forbidden_principal.client_id or ""
                                if forbidden_principal is not None
                                else ""
                            ),
                        )
                        await reject(
                            403,
                            "forbidden",
                            [(b"www-authenticate", self._www_authenticate_forbidden())],
                        )
                        return
                    except OAuthUnauthorizedError:
                        principal = None

            if principal is None:
                auth_bucket_status = _check_and_record_bucket(
                    self.failures,
                    _rate_limit_key(client_ip),
                    now,
                    self.auth_rate,
                    self.max_auth_keys,
                )
                if auth_bucket_status == "rate_limited":
                    log_event(
                        "rate_limited", client=client_ip, status=429, reason="failed_auth_burst"
                    )
                    await reject(429, "Too many requests", retry)
                    return
                if auth_bucket_status == "table_full":
                    log_event(
                        "rate_limited",
                        client=client_ip,
                        status=429,
                        reason="failed_auth_table_full",
                    )
                    await reject(
                        429, "Too many authentication failures", [(b"retry-after", b"10")]
                    )
                    return
                log_event(
                    "auth_failed", client=client_ip, status=401, reason="invalid_credentials"
                )
                await reject(
                    401,
                    "unauthorized",
                    [(b"www-authenticate", self._www_authenticate_unauthorized())],
                )
                return

            if path != "/mcp":
                await reject(404, "Not found")
                return

            # Separate bounded per-identity and global authenticated rate limits.
            identity_key = _identity_rate_key(principal)
            id_bucket_status = _check_and_record_bucket(
                self.identity_requests,
                identity_key,
                now,
                self.identity_rate,
                self.max_identity_keys,
            )
            if id_bucket_status == "rate_limited":
                log_event(
                    "rate_limited", client=client_ip, status=429, reason="identity_rate_limit"
                )
                await reject(429, "Too many requests", retry)
                return
            if id_bucket_status == "table_full":
                log_event(
                    "rate_limited",
                    client=client_ip,
                    status=429,
                    reason="identity_table_full",
                )
                await reject(429, "Too many requests", [(b"retry-after", b"10")])
                return

            while self.requests and self.requests[0] <= now - 60:
                self.requests.popleft()
            if len(self.requests) >= self.global_rate:
                log_event("rate_limited", client=client_ip, status=429, reason="global_rate_limit")
                await reject(429, "Too many requests", retry)
                return
            self.requests.append(now)

            if scope.get("method") != "POST":
                await reject(405, "Method not allowed", [(b"allow", b"POST")])
                return
            if values(b"content-encoding"):
                await reject(415, "Unsupported encoding")
                return
            content_type = values(b"content-type")
            if (
                len(content_type) != 1
                or content_type[0].split(b";", 1)[0].strip().lower() != b"application/json"
            ):
                await reject(415, "Unsupported content type")
                return
            accept = values(b"accept")

            def permits_json(part: bytes) -> bool:
                segments = [x.strip().lower() for x in part.split(b";")]
                if segments[0] not in (b"application/json", b"*/*"):
                    return False
                for parameter in segments[1:]:
                    key, separator, value = parameter.partition(b"=")
                    if separator and key.strip() == b"q":
                        try:
                            return 0 < float(value.strip()) <= 1
                        except ValueError:
                            return False
                return True

            if accept and not any(
                permits_json(part) for value in accept for part in value.split(b",")
            ):
                await reject(406, "Not acceptable")
                return
            lengths = values(b"content-length")
            if len(lengths) > 1 or (
                lengths
                and (
                    not lengths[0].isdigit()
                    or len(lengths[0]) > 20
                    or int(lengths[0]) > self.max_body_bytes
                )
            ):
                await reject(413, "Body too large")
                return

            async def read_body() -> bytes:
                body = bytearray()
                while True:
                    message = await receive()
                    if message["type"] != "http.request":
                        raise ValueError
                    chunk = message.get("body", b"")
                    if len(body) + len(chunk) > self.max_body_bytes:
                        raise OverflowError
                    body.extend(chunk)
                    if not message.get("more_body", False):
                        return bytes(body)

            try:
                body = await asyncio.wait_for(read_body(), self.body_timeout)
            except TimeoutError:
                log_event("request_timeout", client=client_ip, status=408, reason="body_read_timeout")
                await reject(408, "Request timeout")
                return
            except OverflowError:
                await reject(413, "Body too large")
                return
            except ValueError:
                await reject(400, "Invalid request")
                return

            try:
                def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
                    result: dict[str, Any] = {}
                    for key, value in pairs:
                        if key in result:
                            raise ValueError("Duplicate JSON key")
                        result[key] = value
                    return result

                def reject_constant(_val: str) -> Any:
                    raise ValueError("Invalid JSON constant")

                document = json.loads(
                    body,
                    object_pairs_hook=unique_object,
                    parse_constant=reject_constant,
                )

                def depth(value: Any) -> int:
                    if isinstance(value, dict):
                        return 1 + max((depth(v) for v in value.values()), default=0)
                    if isinstance(value, list):
                        return 1 + max((depth(v) for v in value), default=0)
                    return 0

                if not isinstance(document, dict) or depth(document) > self.max_json_depth:
                    raise ValueError
            except (ValueError, UnicodeError, RecursionError):
                await reject(400, "Invalid JSON")
                return

            delivered = False

            async def replay() -> dict[str, Any]:
                nonlocal delivered
                if not delivered:
                    delivered = True
                    return {"type": "http.request", "body": body, "more_body": False}
                return await receive()

            async def filtered_send(message: dict[str, Any]) -> None:
                nonlocal started
                if message["type"] == "http.response.start":
                    started = True
                    message = dict(
                        message,
                        headers=[
                            (k, v)
                            for k, v in message.get("headers", [])
                            if k.lower() != b"server"
                        ],
                    )
                await send(message)

            request_id = secrets.token_hex(16)
            normalized_headers = [
                (k, v.lower() if k.lower() == b"host" else v) for k, v in headers
            ]
            downstream_scope = dict(
                scope,
                headers=normalized_headers,
                netrecon_auth={
                    "principal": principal,
                    "request_id": request_id,
                    "client_ip": client_ip,
                },
            )
            ctx_tokens = set_request_context(principal, request_id, client_ip)
            try:
                await asyncio.wait_for(
                    self.app(downstream_scope, replay, filtered_send), self.request_timeout
                )
            except TimeoutError:
                log_event(
                    "request_timeout", client=client_ip, status=504, reason="downstream_timeout"
                )
                if not started:
                    await reject(504, "Request timeout")
            except Exception:
                logger.debug("downstream request failed", exc_info=True)
                log_event(
                    "internal_error", client=client_ip, status=500, reason="downstream_exception"
                )
                if not started:
                    await reject(500, "Internal error")
            finally:
                reset_request_context(ctx_tokens)
        finally:
            self.active -= 1
