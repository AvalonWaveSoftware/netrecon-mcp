"""A bounded, pinned, direct HTTP metadata check with hop-by-hop egress enforcement."""

from __future__ import annotations

import errno
import ipaddress
import json
import logging
import re
import selectors
import socket
import ssl
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from contextlib import contextmanager
from datetime import UTC
from typing import Any
from urllib.parse import urljoin, urlsplit

from .runner import BusyError, CommandTimeoutError
from .sanitize import sanitize_single_line, sanitize_url_for_audit
from .targets import (
    TargetDeniedError,
    TargetResolutionError,
    TargetValidationError,
    check_ip_allowed,
    resolve_and_pin_target,
    validate_hostname,
    validate_ip_literal,
)

logger = logging.getLogger(__name__)

_DNS = ThreadPoolExecutor(max_workers=8, thread_name_prefix="http-check-dns")
_DNS_SLOTS = threading.BoundedSemaphore(8)
_TOKEN = re.compile(rb"\A[!#$%&'*+.^_`|~0-9A-Za-z-]+\Z")
_STATUS = re.compile(rb"\AHTTP/1\.[01] ([1-5][0-9]{2}) ([\x20-\x7e\x80-\xff]*)\Z")
_SCHEME_PREFIX_RE = re.compile(r"\A(?i:https?)://")
_LOCATION_SCHEME_RE = re.compile(r"\A[A-Za-z][A-Za-z0-9+.-]*:")
_PORT_SUFFIX_RE = re.compile(r"\A:[0-9]+\Z")
_HEX2_RE = re.compile(r"\A[0-9a-fA-F]{2}\Z")
_DIGITS_RE = re.compile(r"\A[0-9]+\Z")
_SENSITIVE = {
    "set-cookie",
    "www-authenticate",
    "proxy-authenticate",
    "authentication-info",
    "authorization",
    "proxy-authorization",
}
IDLE_IO_TIMEOUT = 20.0


def _http_policy(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> None:
    """Re-verify the fixed self-protection block on every resolved HTTP address."""
    check_ip_allowed(ip)


def _parse_url(url: str) -> tuple[str, str, str, int, str, str, str]:
    if (
        not isinstance(url, str)
        or not 1 <= len(url) <= 2048
        or not url.isascii()
        or any(ord(c) <= 32 or ord(c) == 127 for c in url)
        or "\\" in url
        or "#" in url
    ):
        raise TargetValidationError("Invalid URL")
    if _SCHEME_PREFIX_RE.match(url) is None:
        raise TargetValidationError("Invalid URL")
    try:
        parts = urlsplit(url)
        scheme = parts.scheme.lower()
        authority = parts.netloc
        if not authority or "@" in authority or "%" in authority:
            raise ValueError
        port = 443 if scheme == "https" else 80
        if authority.startswith("["):
            end = authority.find("]")
            if end < 0:
                raise ValueError
            host = str(validate_ip_literal(authority[1:end]))
            if not isinstance(ipaddress.ip_address(host), ipaddress.IPv6Address):
                raise ValueError
            rest = authority[end + 1 :]
            display = f"[{host}]"
        else:
            if any(c in authority for c in "[]") or authority.count(":") > 1:
                raise ValueError
            raw_host, sep, port_text = authority.partition(":")
            rest = sep + port_text
            try:
                host = str(validate_ip_literal(raw_host))
            except TargetValidationError:
                host = validate_hostname(raw_host)
            display = host
        if rest and (_PORT_SUFFIX_RE.fullmatch(rest) is None or int(rest[1:]) != port):
            raise ValueError
        path = parts.path or "/"
        for component in (path, parts.query):
            i = 0
            while i < len(component):
                if component[i] == "%":
                    if (
                        i + 2 >= len(component)
                        or _HEX2_RE.fullmatch(component[i + 1 : i + 3]) is None
                    ):
                        raise ValueError
                    value = int(component[i + 1 : i + 3], 16)
                    if value < 32 or value == 127:
                        raise ValueError
                    i += 3
                else:
                    i += 1
        origin = path + ("?" + parts.query if "?" in url else "")
        base = f"{scheme}://{display}{path}"
        return scheme, host, display, port, origin, base, base + ("?" + parts.query if "?" in url else "")
    except (ValueError, TargetValidationError) as exc:
        raise TargetValidationError("Invalid URL") from exc


def configure_dns_pool(size: int) -> None:
    if type(size) is not int or not 8 <= size <= 32:
        raise ValueError("Invalid DNS pool size")
    global _DNS, _DNS_SLOTS
    _DNS.shutdown(wait=False)
    _DNS = ThreadPoolExecutor(max_workers=size, thread_name_prefix="http-check-dns")
    _DNS_SLOTS = threading.BoundedSemaphore(size)


def _remaining(deadline: float, cancel_event: threading.Event | None = None) -> float:
    if cancel_event is not None and cancel_event.is_set():
        raise CommandTimeoutError("HTTP check cancelled")
    left = deadline - time.monotonic()
    if left <= 0:
        raise CommandTimeoutError("HTTP check timed out")
    return left


def _io_timeout(deadline: float, cancel_event: threading.Event | None = None) -> float:
    return min(IDLE_IO_TIMEOUT, _remaining(deadline, cancel_event))


def _set_io_timeout(
    sock: socket.socket,
    deadline: float,
    cancel_event: threading.Event | None = None,
) -> None:
    sock.settimeout(_io_timeout(deadline, cancel_event))


def _resolve(
    host: str,
    allowed_cidrs: Any,
    resolver: Any,
    deadline: float,
    cancel_event: threading.Event | None = None,
) -> str:
    # Literal addresses need no DNS worker.
    try:
        validate_ip_literal(host)
    except TargetValidationError:
        pass
    else:
        pinned = resolve_and_pin_target(host, allowed_cidrs, resolver, extra_policy=_http_policy)
        return pinned.pinned_ip
    _remaining(deadline, cancel_event)
    slots = _DNS_SLOTS
    if not slots.acquire(blocking=False):
        raise BusyError("DNS busy")
    try:
        future = _DNS.submit(
            resolve_and_pin_target,
            host,
            allowed_cidrs,
            resolver,
            extra_policy=_http_policy,
        )
    except BaseException:
        slots.release()
        raise
    future.add_done_callback(lambda _: slots.release())
    try:
        resolve_deadline = min(deadline, time.monotonic() + 2.0)
        while True:
            remaining = _remaining(resolve_deadline, cancel_event)
            try:
                pinned = future.result(timeout=min(0.1, remaining))
                return pinned.pinned_ip
            except FutureTimeout:
                continue
    finally:
        future.cancel()


def _connect(
    ip: str, port: int, deadline: float, cancel_event: threading.Event | None = None
) -> socket.socket:
    address = ipaddress.ip_address(ip)
    sock = socket.socket(
        socket.AF_INET if address.version == 4 else socket.AF_INET6,
        socket.SOCK_STREAM,
    )
    try:
        sock.setblocking(False)
        result = sock.connect_ex((ip, port) if address.version == 4 else (ip, port, 0, 0))
        if result not in (0, errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EALREADY, errno.EINTR):
            raise OSError(result, "TCP connection failed")
        connect_deadline = min(deadline, time.monotonic() + IDLE_IO_TIMEOUT)
        with selectors.DefaultSelector() as sel:
            sel.register(sock, selectors.EVENT_WRITE)
            while result != 0:
                remaining = _remaining(connect_deadline, cancel_event)
                events = sel.select(timeout=min(0.05, remaining))
                if events:
                    result = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                    if result:
                        raise OSError(result, "TCP connection failed")
        _remaining(deadline, cancel_event)
        _set_io_timeout(sock, deadline, cancel_event)
        return sock
    except BaseException:
        sock.close()
        raise


def _force_close_socket(sock: Any, fired: threading.Event) -> None:
    fired.set()
    shutdown = getattr(sock, "shutdown", None)
    if callable(shutdown):
        try:
            shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
    try:
        sock.close()
    except OSError:
        pass


@contextmanager
def _deadline_watchdog(
    raw_sock: Any,
    deadline: float,
    cancel_event: threading.Event | None = None,
) -> Any:
    remaining = _remaining(deadline, cancel_event)
    # A duplicate retains the underlying connection even after wrap_socket
    # detaches raw_sock; shutting it down interrupts blocked handshake, send,
    # and recv calls across both plain HTTP and TLS.
    dup_fn = getattr(raw_sock, "dup", None)
    if callable(dup_fn):
        watchdog_sock = dup_fn()
        owns_watchdog_sock = True
    else:
        watchdog_sock = raw_sock
        owns_watchdog_sock = False
    fired = threading.Event()
    done = threading.Event()
    timer: threading.Timer | None = None
    watcher: threading.Thread | None = None
    started = False
    try:
        if cancel_event is None:
            timer = threading.Timer(
                max(0.001, remaining),
                _force_close_socket,
                args=(watchdog_sock, fired),
            )
            timer.daemon = True
            timer.start()
            started = True
        else:
            def _watch_cancel_or_deadline() -> None:
                while not done.is_set():
                    if cancel_event.is_set() or time.monotonic() >= deadline:
                        if not done.is_set():
                            _force_close_socket(watchdog_sock, fired)
                        return
                    step = min(0.05, max(0.001, deadline - time.monotonic()))
                    cancel_event.wait(timeout=step)

            watcher = threading.Thread(target=_watch_cancel_or_deadline, daemon=True)
            watcher.start()
            started = True
        yield fired
        if fired.is_set():
            raise CommandTimeoutError("HTTP check timed out")
    except Exception as exc:
        if fired.is_set() or (
            isinstance(exc, (TimeoutError, OSError, ssl.SSLError))
            and (
                time.monotonic() >= deadline
                or (cancel_event is not None and cancel_event.is_set())
            )
        ):
            raise CommandTimeoutError("HTTP check timed out") from exc
        raise
    finally:
        done.set()
        if timer is not None:
            timer.cancel()
            if started:
                timer.join()
        if watcher is not None and started:
            watcher.join(timeout=0.2)
        if owns_watchdog_sock:
            try:
                watchdog_sock.close()
            except OSError:
                pass


def _tls_handshake(
    context: ssl.SSLContext,
    raw_sock: socket.socket,
    host: str,
    deadline: float,
    cancel_event: threading.Event | None = None,
) -> ssl.SSLSocket:
    _set_io_timeout(raw_sock, deadline, cancel_event)
    tls_sock = None
    try:
        tls_sock = context.wrap_socket(
            raw_sock,
            server_hostname=host,
            do_handshake_on_connect=False,
        )
        _set_io_timeout(tls_sock, deadline, cancel_event)
        tls_sock.do_handshake()
        _remaining(deadline, cancel_event)
    except BaseException as exc:
        if tls_sock is not None:
            tls_sock.close()
        if isinstance(exc, (TimeoutError, OSError)) and (
            time.monotonic() >= deadline
            or (cancel_event is not None and cancel_event.is_set())
        ):
            raise CommandTimeoutError("TLS handshake timed out") from exc
        raise
    return tls_sock


def _tls_details(
    sock: ssl.SSLSocket,
    source: str,
    deadline: float,
    cancel_event: threading.Event | None = None,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "verification": "verified" if source == "verified_connection" else "verification_failed",
        "details_source": source,
        "subject": None,
        "issuer": None,
        "sans": [],
        "not_before": None,
        "not_after": None,
        "protocol": None,
        "cipher": None,
        "truncated": False,
    }
    try:
        _remaining(deadline, cancel_event)
        der = sock.getpeercert(binary_form=True)
        _remaining(deadline, cancel_event)
        if not der or len(der) > 65536:
            raise ValueError
        from cryptography import x509

        _remaining(deadline, cancel_event)
        cert = x509.load_der_x509_certificate(der)
        _remaining(deadline, cancel_event)

        def bounded(value: Any, limit: int = 8192) -> str:
            _remaining(deadline, cancel_event)
            text_val = str(value)
            clean = sanitize_single_line(text_val, limit)
            if len(text_val) > limit:
                result["truncated"] = True
            return clean

        result["subject"] = bounded(cert.subject.rfc4514_string())
        result["issuer"] = bounded(cert.issuer.rfc4514_string())
        try:
            _remaining(deadline, cancel_event)
            sans = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            _remaining(deadline, cancel_event)
            for entry in sans:
                _remaining(deadline, cancel_event)
                if len(result["sans"]) >= 100:
                    result["truncated"] = True
                    break
                if isinstance(entry, x509.OtherName):
                    value = entry.value.hex() if isinstance(entry.value, bytes) else str(entry.value)
                    value = f"{entry.type_id.dotted_string}:{value}"
                elif isinstance(entry, x509.DirectoryName):
                    value = entry.value.rfc4514_string()
                else:
                    value = entry.value
                result["sans"].append(bounded(value, 253))
        except x509.ExtensionNotFound:
            pass

        for name in ("not_valid_before", "not_valid_after"):
            value = getattr(cert, name + "_utc", None)
            if value is None:
                value = getattr(cert, name).replace(tzinfo=UTC)
            result["not_before" if name.endswith("before") else "not_after"] = bounded(
                value.isoformat()
            )
        result["protocol"] = bounded(sock.version() or "", 256)
        cipher = sock.cipher()
        result["cipher"] = bounded(cipher[0], 256) if cipher else None
        _remaining(deadline, cancel_event)
    except (CommandTimeoutError, TimeoutError):
        raise
    except Exception:
        logger.debug("HTTP check: TLS details unavailable", exc_info=True)
        _remaining(deadline, cancel_event)
        result.update(
            details_source="unavailable",
            subject=None,
            issuer=None,
            sans=[],
            not_before=None,
            not_after=None,
            protocol=None,
            cipher=None,
        )
    return result


def _context(verified: bool) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if not verified:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _read_headers(
    sock: socket.socket,
    deadline: float,
    cancel_event: threading.Event | None = None,
) -> tuple[int, list[dict[str, str]], list[str]]:
    total = 0
    infos = 0
    field_count = 0
    while True:
        raw = bytearray()
        while not raw.endswith(b"\r\n\r\n"):
            _set_io_timeout(sock, deadline, cancel_event)
            byte = sock.recv(1)
            if not byte:
                raise ValueError("Incomplete headers")
            raw += byte
            total += 1
            if total > 16384:
                raise ValueError("Headers too large")
            if byte == b"\n" and (len(raw) < 2 or raw[-2] != 13):
                raise ValueError("Invalid line ending")
            if len(raw) >= 2 and raw[-2] == 13 and byte != b"\n":
                raise ValueError("Invalid line ending")
            if len(raw.rsplit(b"\r\n", 1)[-1]) > 8192:
                raise ValueError("Line too long")
        lines = bytes(raw[:-4]).split(b"\r\n")
        if len(lines[0]) > 8192 or (match := _STATUS.fullmatch(lines[0])) is None:
            raise ValueError("Invalid status")
        status = int(match.group(1))
        field_count += len(lines) - 1
        if field_count > 100:
            raise ValueError("Too many headers")
        headers: list[dict[str, str]] = []
        locations: list[str] = []
        lengths: list[str] = []
        transfer: list[str] = []
        for line in lines[1:]:
            if len(line) > 8192 or line.startswith((b" ", b"\t")) or b":" not in line:
                raise ValueError("Invalid header")
            name, value = line.split(b":", 1)
            if _TOKEN.fullmatch(name) is None or any(
                c < 32 and c != 9 or c == 127 for c in value
            ):
                raise ValueError("Invalid header")
            key = name.decode("ascii").lower()
            value_text = value.strip(b" \t").decode("latin-1")
            if key == "location":
                locations.append(value_text)
            if key == "content-length":
                lengths.extend(x.strip() for x in value_text.split(","))
            if key == "transfer-encoding":
                transfer.append(value_text)
            headers.append(
                {
                    "name": sanitize_single_line(name.decode("ascii"), 256),
                    "value": "[redacted]"
                    if key in _SENSITIVE
                    else sanitize_single_line(value_text, 8192),
                }
            )
        if (
            lengths
            and (
                any(_DIGITS_RE.fullmatch(x) is None for x in lengths)
                or len(set(lengths)) != 1
            )
        ) or (lengths and transfer):
            raise ValueError("Conflicting framing")
        if 100 <= status < 200:
            infos += 1
            if infos > 4 or status == 101:
                raise ValueError("Too many informational responses")
            continue
        return status, headers, locations


def run_http_check(
    url: str,
    method: str,
    timeout_s: int = 10,
    max_redirects: int = 0,
    allowed_cidrs: Any = (),
    resolver: Any = None,
    *,
    _port_override: int | None = None,
    _connect_port_override: int | None = None,
    _audit_info: dict[str, Any] | None = None,
    _cancel_event: threading.Event | None = None,
) -> dict[str, Any]:
    start = time.monotonic()
    deadline = start + timeout_s
    result: dict[str, Any] = {
        "ok": False,
        "tool": "http_check",
        "exit_code": None,
        "stdout": "",
        "stderr": "",
        "truncated": False,
        "untrusted_output": True,
        "error": None,
        "data": {
            "status_code": None,
            "headers": [],
            "final_url": None,
            "elapsed_ms": 0,
            "redirects_followed": 0,
            "tls": None,
        },
    }
    data = result["data"]
    try:
        if (
            method not in ("GET", "HEAD")
            or type(timeout_s) is not int
            or not 1 <= timeout_s <= 20
            or type(max_redirects) is not int
            or not 0 <= max_redirects <= 3
        ):
            raise TargetValidationError("Invalid input")
        seen: set[str] = set()
        current = url
        while True:
            scheme, host, display, port, origin, final, full = _parse_url(current)
            if full in seen:
                raise ValueError("Redirect loop")
            seen.add(full)
            data.update(final_url=final, status_code=None, headers=[], tls=None)
            if _audit_info is not None:
                _audit_info.update(target=sanitize_url_for_audit(current), resolved_ip=None)
            try:
                ip = _resolve(host, allowed_cidrs, resolver, deadline, _cancel_event)
            except TargetDeniedError as exc:
                if _audit_info is not None:
                    _audit_info["resolved_ip"] = exc.resolved_ip
                raise
            if _audit_info is not None:
                _audit_info["resolved_ip"] = ip
            connect_port = (
                _connect_port_override
                if _connect_port_override is not None
                else _port_override
            )
            connect_port = port if connect_port is None else connect_port
            try:
                with (
                    (
                        _connect(ip, connect_port, deadline, _cancel_event)
                        if _cancel_event is not None
                        else _connect(ip, connect_port, deadline)
                    ) as plain,
                    _deadline_watchdog(plain, deadline, _cancel_event),
                ):
                    sock: socket.socket = plain
                    if scheme == "https":
                        context = _context(True)
                        sock = _tls_handshake(
                            context, plain, host, deadline, _cancel_event
                        )
                        try:
                            data["tls"] = _tls_details(
                                sock, "verified_connection", deadline, _cancel_event
                            )
                        except BaseException:
                            sock.close()
                            raise
                        result["truncated"] |= data["tls"]["truncated"]
                    try:
                        _set_io_timeout(sock, deadline, _cancel_event)
                        sock.sendall(
                            (
                                f"{method} {origin} HTTP/1.1\r\n"
                                f"Host: {display}\r\n"
                                "User-Agent: netrecon-mcp-http-check\r\n"
                                "Accept-Encoding: identity\r\n"
                                "Connection: close\r\n\r\n"
                            ).encode("ascii")
                        )
                        status, headers, locations = _read_headers(
                            sock, deadline, _cancel_event
                        )
                    finally:
                        sock.close()
            except ssl.SSLCertVerificationError:
                data["tls"] = {
                    "verification": "verification_failed",
                    "details_source": "unavailable",
                    "subject": None,
                    "issuer": None,
                    "sans": [],
                    "not_before": None,
                    "not_after": None,
                    "protocol": None,
                    "cipher": None,
                    "truncated": False,
                }
                try:
                    with (
                        (
                            _connect(ip, connect_port, deadline, _cancel_event)
                            if _cancel_event is not None
                            else _connect(ip, connect_port, deadline)
                        ) as diagnostic,
                        _deadline_watchdog(diagnostic, deadline, _cancel_event),
                    ):
                        context = _context(False)
                        with _tls_handshake(
                            context, diagnostic, host, deadline, _cancel_event
                        ) as ds:
                            data["tls"] = _tls_details(
                                ds,
                                "unverified_diagnostic_connection",
                                deadline,
                                _cancel_event,
                            )
                            result["truncated"] |= data["tls"]["truncated"]
                except (CommandTimeoutError, TimeoutError):
                    raise
                except Exception:
                    logger.debug("HTTP check: diagnostic TLS handshake failed", exc_info=True)
                    _remaining(deadline, _cancel_event)
                raise ValueError("TLS verification failed")
            data.update(status_code=status, headers=headers)
            if status not in (301, 302, 303, 307, 308) or max_redirects == 0:
                result["ok"] = True
                break
            if len(locations) != 1:
                raise ValueError("Invalid redirect")
            location = locations[0]
            if (
                not location
                or any(ord(c) <= 32 or ord(c) >= 127 for c in location)
                or "\\" in location
            ):
                raise ValueError("Invalid redirect")
            location = location.split("#", 1)[0]
            if not location:
                raise ValueError("Invalid redirect")
            scheme_match = _LOCATION_SCHEME_RE.match(location)
            if scheme_match is not None:
                parsed_location = urlsplit(location)
                if (
                    parsed_location.scheme.lower() not in ("http", "https")
                    or not location[scheme_match.end() :].startswith("//")
                    or not parsed_location.hostname
                ):
                    raise ValueError("Invalid redirect")
            next_url = urljoin(full, location)
            try:
                next_scheme = _parse_url(next_url)[0]
            except TargetValidationError as exc:
                raise ValueError("Invalid redirect") from exc
            if scheme == "https" and next_scheme != "https":
                raise ValueError("Redirect downgrade")
            if data["redirects_followed"] >= max_redirects:
                raise ValueError("Redirect limit")
            data["redirects_followed"] += 1
            current = next_url
    except (TargetValidationError, TargetDeniedError, TargetResolutionError) as exc:
        if _audit_info is not None:
            _audit_info["decision"] = "error" if isinstance(exc, TargetResolutionError) else "deny"
        result["error"] = {
            "code": "TARGET_DENIED", "message": "Target is not permitted or could not be resolved"
        }
    except BusyError:
        result["error"] = {"code": "BUSY", "message": "Server busy"}
    except (CommandTimeoutError, TimeoutError):
        result["error"] = {"code": "TIMEOUT", "message": "HTTP check timed out"}
    except (OSError, ValueError, ssl.SSLError):
        result["error"] = {"code": "TOOL_FAILED", "message": "HTTP check failed"}
    except Exception:
        logger.debug("HTTP check: unexpected error", exc_info=True)
        result["error"] = {"code": "INTERNAL_ERROR", "message": "Internal error"}
    data["elapsed_ms"] = int((time.monotonic() - start) * 1000)
    if len(json.dumps(result, ensure_ascii=True).encode("utf-8")) > 32768:
        result.update(
            ok=False,
            truncated=True,
            error={"code": "TOOL_FAILED", "message": "HTTP result too large"},
        )
        data.update(headers=[], tls=None)
    return result
