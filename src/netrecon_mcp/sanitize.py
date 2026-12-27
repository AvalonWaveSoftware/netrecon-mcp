"""Sanitize untrusted output for display and emit structured single-line JSON audit events."""

from __future__ import annotations

import ipaddress
import json
import math
import re
import sys
from contextvars import ContextVar, Token
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from .targets import validate_hostname

_ESCAPE = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b\r\n]*(?:\x07|\x1b\\|(?=\r|\n)|\Z)|[ -/]*[@-~]?)"
    r"|\x9b[0-?]*[ -/]*[@-~]|\x9d[^\x07\x9c\r\n]*(?:\x07|\x9c|(?=\r|\n)|\Z)"
)
_BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A)) | {0x200E, 0x200F, 0x061C}

# Scrub credential material and JWT fragments from any audit string.
_AUTH_HEADER_RE = re.compile(r"(?i)\b(?:proxy-)?authorization\s*:\s*[^\s,;]+(?:\s+[^\s,;]+)?")
_BEARER_OR_BASIC_RE = re.compile(r"(?i)\b(?:bearer|basic)\s+\S+")
_JWT_FRAGMENT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{4,}(?:\.[A-Za-z0-9_-]*){0,2}")

_IDENTITY_FIELDS = ("iss", "sub", "oid", "tid", "client_id")
_STATIC_BEARER_MODES = frozenset({"bearer", "static_bearer", "static-bearer"})
_ALLOWED_DECISIONS = frozenset({"allow", "deny", "error"})
_DECISION_TO_EVENT = {
    "allow": "tool_executed",
    "deny": "tool_denied",
    "error": "tool_error",
}

_REQUEST_CONTEXT: ContextVar[dict[str, Any] | None] = ContextVar(
    "netrecon_request_context", default=None
)


def sanitize_url_for_audit(url: str) -> str:
    """Return only a validated URL origin, or an empty string on malformed input."""
    try:
        if (not isinstance(url, str) or not 1 <= len(url) <= 2048
                or any(c == "\\" or c.isspace() or ord(c) < 32
                       or 127 <= ord(c) <= 159 for c in url)):
            return ""
        parts = urlsplit(url)
        if parts.scheme.lower() not in ("http", "https") or not parts.netloc:
            return ""
        if parts.netloc.count("@") > 1:
            return ""
        authority = parts.netloc.rsplit("@", 1)[-1]
        if authority.startswith("["):
            end = authority.find("]")
            if end < 0 or "%" in authority[1:end]:
                return ""
            host = f"[{ipaddress.IPv6Address(authority[1:end])}]"
            suffix = authority[end + 1:]
        else:
            raw_host, sep, port_text = authority.partition(":")
            suffix = sep + port_text
            try:
                host = str(ipaddress.IPv4Address(raw_host))
            except ValueError:
                host = validate_hostname(raw_host)
        if suffix and (
            not re.fullmatch(r":[0-9]{1,5}", suffix) or not 1 <= int(suffix[1:]) <= 65535
        ):
            return ""
        return f"{parts.scheme.lower()}://{host}{suffix}"
    except (ValueError, TypeError):
        return ""


def sanitize_output(raw: bytes, max_bytes: int) -> tuple[str, bool]:
    if max_bytes < 0:
        raise ValueError("Invalid output limit")
    text = _ESCAPE.sub("", raw[:max_bytes].decode("utf-8", errors="replace"))
    text = "".join(
        c
        for c in text
        if (
            ord(c) not in _BIDI
            and (c in "\n\t" or (ord(c) >= 32 and not 0x7F <= ord(c) <= 0x9F))
        )
    )
    return text, len(raw) > max_bytes


def sanitize_single_line(text: str, max_len: int = 8192) -> str:
    """Remove terminal escapes and control characters from untrusted text."""
    if max_len < 0:
        raise ValueError("Invalid output limit")
    text = _ESCAPE.sub("", text)
    return "".join(
        " " if c in "\r\n\t" else c
        for c in text
        if ord(c) not in _BIDI
        and (c in "\r\n\t" or (ord(c) >= 32 and not 0x7F <= ord(c) <= 0x9F))
    )[:max_len]


def _scrub_secrets(text: str) -> str:
    text = _AUTH_HEADER_RE.sub("[redacted]", text)
    text = _BEARER_OR_BASIC_RE.sub("[redacted]", text)
    text = _JWT_FRAGMENT_RE.sub("[redacted]", text)
    return text


def sanitize_log_str(value: str, max_len: int = 256) -> str:
    if max_len < 0:
        raise ValueError("Invalid log length limit")
    cleaned = sanitize_single_line(str(value), max(0, max_len) * 4)
    cleaned = _scrub_secrets(cleaned)
    return cleaned[:max_len]


def _sanitize_optional_field(value: Any, max_len: int = 256) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        value = str(value)
    return sanitize_log_str(value, max_len)


def log_event(event: str, **fields: Any) -> None:
    safe = {"event": sanitize_log_str(event)}
    for key, value in fields.items():
        if any(
            word in key.lower()
            for word in ("token", "secret", "authorization", "stdout", "stderr", "output")
        ):
            continue
        safe[sanitize_log_str(key)] = sanitize_log_str(str(value))
    print(json.dumps(safe, ensure_ascii=True), file=sys.stderr, flush=True)


def set_request_context(
    request_id: str,
    auth_mode: str,
    client_ip: str,
    principal: dict[str, str | None] | None = None,
) -> Token[dict[str, Any] | None]:
    """Bind sanitized request-scoped audit metadata for the current async execution context."""
    clean_auth_mode = sanitize_log_str(auth_mode, 64)
    ctx: dict[str, Any] = {
        "request_id": sanitize_log_str(request_id, 128),
        "auth_mode": clean_auth_mode,
        "client_ip": sanitize_log_str(client_ip, 64),
    }
    use_claims = (
        isinstance(principal, dict)
        and clean_auth_mode.lower() not in _STATIC_BEARER_MODES
    )
    for claim in _IDENTITY_FIELDS:
        raw_val = principal.get(claim) if use_claims and principal is not None else None
        ctx[claim] = _sanitize_optional_field(raw_val, 256)
    return _REQUEST_CONTEXT.set(ctx)


def reset_request_context(token: Token[dict[str, Any] | None]) -> None:
    """Restore the previous request-scoped audit context."""
    _REQUEST_CONTEXT.reset(token)


def get_request_context() -> dict[str, Any] | None:
    """Return a shallow copy of the current request-scoped audit context, if any."""
    ctx = _REQUEST_CONTEXT.get()
    if ctx is None:
        return None
    return dict(ctx)


def format_audit_event(
    tool: str,
    target: str | None,
    resolved_ip: str | None,
    decision: str,
    duration_ms: float,
    extra_error_code: str | None = None,
) -> str:
    """Format a single-line, bounded, sanitized JSON audit event."""
    ctx = _REQUEST_CONTEXT.get()
    clean_decision = sanitize_log_str(decision, 32).lower()
    if clean_decision not in _ALLOWED_DECISIONS:
        clean_decision = "error"

    try:
        numeric_duration = float(duration_ms)
    except (TypeError, ValueError):
        numeric_duration = 0.0
    if not math.isfinite(numeric_duration) or numeric_duration < 0:
        numeric_duration = 0.0
    bounded_duration = round(numeric_duration, 3)

    timestamp = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    record: dict[str, Any] = {
        "timestamp": timestamp,
        "event": _DECISION_TO_EVENT[clean_decision],
        "request_id": ctx["request_id"] if ctx is not None else None,
        "auth_mode": ctx["auth_mode"] if ctx is not None else None,
        "iss": ctx["iss"] if ctx is not None else None,
        "sub": ctx["sub"] if ctx is not None else None,
        "oid": ctx["oid"] if ctx is not None else None,
        "tid": ctx["tid"] if ctx is not None else None,
        "client_id": ctx["client_id"] if ctx is not None else None,
        "client_ip": ctx["client_ip"] if ctx is not None else None,
        "tool": sanitize_log_str(tool, 64),
        "target": _sanitize_optional_field(target, 256),
        "resolved_ip": _sanitize_optional_field(resolved_ip, 64),
        "decision": clean_decision,
        "duration_ms": bounded_duration,
        "error_code": _sanitize_optional_field(extra_error_code, 64),
    }
    line = json.dumps(record, ensure_ascii=True, separators=(",", ":"))
    if "\n" in line or "\r" in line:
        line = line.replace("\r", " ").replace("\n", " ")
    return line


def emit_audit_event(
    tool: str,
    target: str | None,
    resolved_ip: str | None,
    decision: str,
    duration_ms: float,
    extra_error_code: str | None = None,
) -> None:
    """Emit a structured single-line JSON audit event to stderr."""
    line = format_audit_event(
        tool=tool,
        target=target,
        resolved_ip=resolved_ip,
        decision=decision,
        duration_ms=duration_ms,
        extra_error_code=extra_error_code,
    )
    print(line, file=sys.stderr, flush=True)
