"""Pure ASGI request security layer."""
import asyncio
import hashlib
import hmac
import ipaddress
import json
import time
from collections import deque
from typing import Any

from .config import Config
from .sanitize import log_event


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


class HttpSecurityMiddleware:
    def __init__(self, app: Any, config: Config, token_digest: bytes, *, max_body_bytes: int = 65536,
                 max_header_bytes: int = 16384, max_json_depth: int = 16,
                 body_read_timeout_s: float = 10.0, request_timeout_s: float = 35.0,
                 max_concurrent_requests: int = 8, global_rate_per_min: int = 30,
                 failed_auth_per_min: int = 10, max_failed_auth_keys: int = 1024):
        if not isinstance(token_digest, bytes) or len(token_digest) != 32:
            raise ValueError("Invalid token digest")
        self.app, self.config, self.token_digest = app, config, token_digest
        self.max_body_bytes, self.max_header_bytes, self.max_json_depth = max_body_bytes, max_header_bytes, max_json_depth
        self.body_timeout, self.request_timeout = body_read_timeout_s, request_timeout_s
        self.max_concurrent, self.global_rate, self.auth_rate = max_concurrent_requests, global_rate_per_min, failed_auth_per_min
        self.max_auth_keys = max_failed_auth_keys
        self.active = 0
        self.requests: deque[float] = deque()
        self.failures: dict[str, deque[float]] = {}

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] == "lifespan":
            await self.app(scope, receive, send)
            return
        if scope["type"] != "http":
            return

        async def reject(status: int, message: str, headers: list[tuple[bytes, bytes]] | None = None) -> None:
            body = json.dumps({"error": message}).encode()
            await send({"type": "http.response.start", "status": status,
                        "headers": [(b"content-type", b"application/json"),
                                    (b"content-length", str(len(body)).encode()), *(headers or [])]})
            await send({"type": "http.response.body", "body": body})

        retry = [(b"retry-after", b"60")]
        client_ip = str((scope.get("client") or ("unknown",))[0])
        if self.active >= self.max_concurrent:
            log_event("rate_limited", client=client_ip, status=429, reason="max_concurrent_requests")
            await reject(429, "Too many requests", retry)
            return
        self.active += 1
        started = False
        try:
            now = time.monotonic()
            headers = scope.get("headers", [])
            raw_path = scope.get("raw_path")
            if raw_path is None:
                raw_path = scope.get("path", "").encode("utf-8", errors="replace")
            request_target_size = (len(raw_path)
                                   + len(scope.get("query_string") or b""))
            if (len(headers) > 64 or request_target_size + sum(len(k) + len(v) for k, v in headers)
                    > self.max_header_bytes):
                await reject(431, "Headers too large")
                return
            if scope.get("path") != "/mcp":
                await reject(404, "Not found")
                return
            def values(name: bytes) -> list[bytes]:
                return [v for k, v in headers if k.lower() == name]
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
            if len(origins) > 1 or (origins and origins[0].decode("latin-1") not in self.config.allowed_origins):
                log_event("origin_denied", client=client_ip, status=403, reason="origin_not_allowed")
                await reject(403, "Origin denied")
                return
            if scope.get("query_string"):
                await reject(400, "Query string not allowed")
                return
            auth = values(b"authorization")
            val = auth[0].decode("latin-1") if len(auth) == 1 else ""
            token_str = val[7:] if len(val) > 7 and val[:7].lower() == "bearer " else ""
            valid = (bool(token_str) and not any(c.isspace() for c in token_str)
                     and hmac.compare_digest(hashlib.sha256(token_str.encode("latin-1")).digest(),
                                             self.token_digest))
            if not valid:
                key = _rate_limit_key(client_ip)
                failures = self.failures.get(key, deque())
                while failures and failures[0] <= now - 60:
                    failures.popleft()
                if len(failures) >= self.auth_rate:
                    log_event("rate_limited", client=client_ip, status=429, reason="failed_auth_burst")
                    await reject(429, "Too many requests", retry)
                    return
                if key not in self.failures and len(self.failures) >= self.max_auth_keys:
                    for existing_key, bucket in list(self.failures.items()):
                        while bucket and bucket[0] <= now - 60:
                            bucket.popleft()
                        if not bucket:
                            del self.failures[existing_key]
                    if len(self.failures) >= self.max_auth_keys:
                        log_event("rate_limited", client=client_ip, status=429,
                                  reason="failed_auth_table_full")
                        await reject(429, "Too many authentication failures", [(b"retry-after", b"10")])
                        return
                failures.append(now)
                self.failures[key] = failures
                log_event("auth_failed", client=client_ip, status=401, reason="invalid_credentials")
                await reject(401, "Unauthorized", [(b"www-authenticate", b"Bearer")])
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
            if len(content_type) != 1 or content_type[0].split(b";", 1)[0].strip().lower() != b"application/json":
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
            if accept and not any(permits_json(part) for value in accept for part in value.split(b",")):
                await reject(406, "Not acceptable")
                return
            lengths = values(b"content-length")
            if len(lengths) > 1 or (lengths and (not lengths[0].isdigit() or
                    len(lengths[0]) > 20 or int(lengths[0]) > self.max_body_bytes)):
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
                document = json.loads(body, object_pairs_hook=unique_object,
                                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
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
                    message = dict(message, headers=[(k, v) for k, v in message.get("headers", []) if k.lower() != b"server"])
                await send(message)
            normalized_headers = [(k, v.lower() if k.lower() == b"host" else v) for k, v in headers]
            downstream_scope = dict(scope, headers=normalized_headers)
            try:
                await asyncio.wait_for(self.app(downstream_scope, replay, filtered_send), self.request_timeout)
            except TimeoutError:
                log_event("request_timeout", client=client_ip, status=504, reason="downstream_timeout")
                if not started:
                    await reject(504, "Request timeout")
            except Exception:
                log_event("internal_error", client=client_ip, status=500, reason="downstream_exception")
                if not started:
                    await reject(500, "Internal error")
        finally:
            self.active -= 1
