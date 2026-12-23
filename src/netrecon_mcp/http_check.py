"""A bounded, pinned, direct HTTP metadata check."""
import ipaddress
import json
import re
import socket
import ssl
import threading
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from contextlib import contextmanager
from urllib.parse import urljoin, urlsplit

from .runner import BusyError, CommandTimeoutError
from .sanitize import sanitize_single_line
from .targets import (TargetDeniedError, TargetResolutionError, TargetValidationError,
                      resolve_and_pin_target, validate_hostname, validate_ip_literal)

_DNS = ThreadPoolExecutor(max_workers=4, thread_name_prefix="http-check-dns")
_DNS_SLOTS = threading.BoundedSemaphore(4)
_TOKEN = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+\Z")
_STATUS = re.compile(rb"HTTP/1\.1 ([1-5][0-9]{2}) ([\x20-\x7e\x80-\xff]*)\Z")
_SENSITIVE = {"set-cookie", "www-authenticate", "proxy-authenticate", "authentication-info",
              "authorization", "proxy-authorization"}
_LINK_V4 = ipaddress.ip_network("169.254.0.0/16")
_LINK_V6 = ipaddress.ip_network("fe80::/10")
IDLE_IO_TIMEOUT = 2.0


def _http_policy(ip):
    if isinstance(ip, ipaddress.IPv4Address):
        if ip in _LINK_V4:
            raise TargetDeniedError("Target denied")
        return
    if ip in _LINK_V6 or ip == ipaddress.ip_address("fd00:ec2::254"):
        raise TargetDeniedError("Target denied")
    # Extract mapped, compatible, SIIT, NAT64 well-known, 6to4 and both
    # Teredo IPv4 addresses and re-check each against the IPv4 deny rules.
    embedded = []
    if ip.ipv4_mapped:
        embedded.append(ip.ipv4_mapped)
    if int(ip) >> 32 == 0 and int(ip) > 1:
        embedded.append(ipaddress.IPv4Address(int(ip) & 0xffffffff))
    if ip in ipaddress.ip_network("64:ff9b::/96"):
        embedded.append(ipaddress.IPv4Address(int(ip) & 0xffffffff))
    if ip in ipaddress.ip_network("::ffff:0:0:0/96"):
        embedded.append(ipaddress.IPv4Address(int(ip) & 0xffffffff))
    if ip in ipaddress.ip_network("64:ff9b:1::/48"):
        # RFC 6052 embeds IPv4 bits around the reserved u octet; deny the
        # entire prefix, as the shared target policy does.
        raise TargetDeniedError("Target denied")
    if ip.sixtofour:
        embedded.append(ip.sixtofour)
    if ip.teredo:
        embedded.extend(ip.teredo)
    from .targets import _HARD_DENY_V4
    if any(not v.is_global or v in _LINK_V4 or v.is_private or v.is_loopback
           or v.is_link_local or v.is_multicast or v.is_reserved or v.is_unspecified
           or any(v in net for net in _HARD_DENY_V4) for v in embedded):
        raise TargetDeniedError("Target denied")


def _parse_url(url):
    if (not isinstance(url, str) or not 1 <= len(url) <= 2048 or not url.isascii()
            or any(ord(c) <= 32 or ord(c) == 127 for c in url)
            or "\\" in url or "#" in url):
        raise TargetValidationError("Invalid URL")
    if not re.match(r"(?i)^https?://", url):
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
            rest = authority[end + 1:]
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
        if rest and (not re.fullmatch(r":[0-9]+", rest) or int(rest[1:]) != port):
            raise ValueError
        path = parts.path or "/"
        for component in (path, parts.query):
            i = 0
            while i < len(component):
                if component[i] == "%":
                    if i + 2 >= len(component) or not re.fullmatch(r"[0-9a-fA-F]{2}", component[i+1:i+3]):
                        raise ValueError
                    value = int(component[i+1:i+3], 16)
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


def _remaining(deadline):
    left = deadline - time.monotonic()
    if left <= 0:
        raise CommandTimeoutError("HTTP check timed out")
    return left


def _io_timeout(deadline):
    return min(IDLE_IO_TIMEOUT, _remaining(deadline))


def _set_io_timeout(sock, deadline):
    sock.settimeout(_io_timeout(deadline))


def _resolve(host, allowed_cidrs, resolver, deadline):
    # Literal addresses need no DNS worker.
    try:
        validate_ip_literal(host)
    except TargetValidationError:
        pass
    else:
        return resolve_and_pin_target(host, allowed_cidrs, resolver, extra_policy=_http_policy)
    _remaining(deadline)
    if not _DNS_SLOTS.acquire(blocking=False):
        raise BusyError("DNS busy")
    try:
        future = _DNS.submit(resolve_and_pin_target, host, allowed_cidrs, resolver,
                             extra_policy=_http_policy)
    except BaseException:
        _DNS_SLOTS.release()
        raise
    future.add_done_callback(lambda _: _DNS_SLOTS.release())
    try:
        return future.result(timeout=_remaining(deadline))
    except FutureTimeout as exc:
        raise CommandTimeoutError("HTTP check timed out") from exc


def _connect(ip, port, deadline):
    address = ipaddress.ip_address(ip)
    sock = socket.socket(
        socket.AF_INET if address.version == 4 else socket.AF_INET6,
        socket.SOCK_STREAM,
    )
    try:
        _set_io_timeout(sock, deadline)
        sock.connect((ip, port) if address.version == 4 else (ip, port, 0, 0))
        return sock
    except BaseException:
        sock.close()
        raise


def _force_close_socket(sock, fired):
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
def _deadline_watchdog(raw_sock, deadline):
    remaining = _remaining(deadline)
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
    timer = None
    started = False
    try:
        timer = threading.Timer(
            max(0.001, remaining),
            _force_close_socket,
            args=(watchdog_sock, fired),
        )
        timer.daemon = True
        timer.start()
        started = True
        yield fired
        if fired.is_set():
            raise CommandTimeoutError("HTTP check timed out")
    except Exception as exc:
        if fired.is_set() or (
            isinstance(exc, (TimeoutError, OSError, ssl.SSLError))
            and time.monotonic() >= deadline
        ):
            raise CommandTimeoutError("HTTP check timed out") from exc
        raise
    finally:
        if timer is not None:
            timer.cancel()
        if started:
            timer.join()
        if owns_watchdog_sock:
            try:
                watchdog_sock.close()
            except OSError:
                pass


def _tls_handshake(context, raw_sock, host, deadline):
    _set_io_timeout(raw_sock, deadline)
    tls_sock = None
    try:
        tls_sock = context.wrap_socket(
            raw_sock,
            server_hostname=host,
            do_handshake_on_connect=False,
        )
        _set_io_timeout(tls_sock, deadline)
        tls_sock.do_handshake()
        _remaining(deadline)
    except BaseException as exc:
        if tls_sock is not None:
            tls_sock.close()
        if isinstance(exc, (TimeoutError, OSError)) and time.monotonic() >= deadline:
            raise CommandTimeoutError("TLS handshake timed out") from exc
        raise
    return tls_sock


def _tls_details(sock, source, deadline):
    result = {"verification": "verified" if source == "verified_connection" else "verification_failed",
              "details_source": source, "subject": None, "issuer": None, "sans": [],
              "not_before": None, "not_after": None, "protocol": None, "cipher": None,
              "truncated": False}
    try:
        _remaining(deadline)
        der = sock.getpeercert(binary_form=True)
        _remaining(deadline)
        if not der or len(der) > 65536:
            raise ValueError
        from cryptography import x509
        _remaining(deadline)
        cert = x509.load_der_x509_certificate(der)
        _remaining(deadline)
        def bounded(value, limit=8192):
            _remaining(deadline)
            value = str(value)
            clean = sanitize_single_line(value, limit)
            if len(value) > limit:
                result["truncated"] = True
            return clean
        result["subject"] = bounded(cert.subject.rfc4514_string())
        result["issuer"] = bounded(cert.issuer.rfc4514_string())
        try:
            _remaining(deadline)
            sans = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            _remaining(deadline)
            for entry in sans:
                _remaining(deadline)
                if len(result["sans"]) >= 100:
                    result["truncated"] = True
                    break
                result["sans"].append(bounded(entry.value, 253))
        except x509.ExtensionNotFound:
            pass
        from datetime import timezone
        for name in ("not_valid_before", "not_valid_after"):
            value = getattr(cert, name + "_utc", None)
            if value is None:
                value = getattr(cert, name).replace(tzinfo=timezone.utc)
            result["not_before" if name.endswith("before") else "not_after"] = bounded(value.isoformat())
        result["protocol"] = bounded(sock.version() or "", 256)
        cipher = sock.cipher()
        result["cipher"] = bounded(cipher[0], 256) if cipher else None
        _remaining(deadline)
    except (CommandTimeoutError, socket.timeout, TimeoutError):
        raise
    except Exception:
        _remaining(deadline)
        if source != "verified_connection":
            result.update(details_source="unavailable", subject=None, issuer=None, sans=[],
                          not_before=None, not_after=None, protocol=None, cipher=None)
    return result


def _context(verified):
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if not verified:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _read_headers(sock, deadline):
    total = 0
    infos = 0
    field_count = 0
    while True:
        raw = bytearray()
        while not raw.endswith(b"\r\n\r\n"):
            _set_io_timeout(sock, deadline)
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
        if len(lines[0]) > 8192 or not (match := _STATUS.fullmatch(lines[0])):
            raise ValueError("Invalid status")
        status = int(match.group(1))
        field_count += len(lines) - 1
        if field_count > 100:
            raise ValueError("Too many headers")
        headers = []
        locations = []
        lengths = []
        transfer = []
        for line in lines[1:]:
            if len(line) > 8192 or line.startswith((b" ", b"\t")) or b":" not in line:
                raise ValueError("Invalid header")
            name, value = line.split(b":", 1)
            if not _TOKEN.fullmatch(name) or any(c < 32 and c != 9 or c == 127 for c in value):
                raise ValueError("Invalid header")
            key = name.decode("ascii").lower()
            value_text = value.strip(b" \t").decode("latin-1")
            if key == "location":
                locations.append(value_text)
            if key == "content-length":
                lengths.extend(x.strip() for x in value_text.split(","))
            if key == "transfer-encoding":
                transfer.append(value_text)
            headers.append({"name": sanitize_single_line(name.decode("ascii"), 256),
                            "value": "[redacted]" if key in _SENSITIVE else sanitize_single_line(value_text, 8192)})
        if ((lengths and (any(not re.fullmatch(r"[0-9]+", x) for x in lengths) or len(set(lengths)) != 1))
                or (lengths and transfer)):
            raise ValueError("Conflicting framing")
        if 100 <= status < 200:
            infos += 1
            if infos > 4 or status == 101:
                raise ValueError("Too many informational responses")
            continue
        return status, headers, locations


def run_http_check(url, method, timeout_s=10, max_redirects=0, allowed_cidrs=(), resolver=None, *, _port_override=None, _connect_port_override=None):
    start = time.monotonic()
    deadline = start + timeout_s
    result = {"ok": False, "tool": "http_check", "exit_code": None, "stdout": "", "stderr": "",
              "truncated": False, "untrusted_output": True, "error": None,
              "data": {"status_code": None, "headers": [], "final_url": None, "elapsed_ms": 0,
                       "redirects_followed": 0, "tls": None}}
    data = result["data"]
    try:
        if method not in ("GET", "HEAD") or type(timeout_s) is not int or not 1 <= timeout_s <= 20 or type(max_redirects) is not int or not 0 <= max_redirects <= 3:
            raise TargetValidationError("Invalid input")
        seen = set()
        current = url
        while True:
            scheme, host, display, port, origin, final, full = _parse_url(current)
            if full in seen:
                raise ValueError("Redirect loop")
            seen.add(full)
            data.update(final_url=final, status_code=None, headers=[], tls=None)
            ip = _resolve(host, allowed_cidrs, resolver, deadline)
            connect_port = _connect_port_override if _connect_port_override is not None else _port_override
            connect_port = port if connect_port is None else connect_port
            try:
                with _connect(ip, connect_port, deadline) as plain:
                    with _deadline_watchdog(plain, deadline):
                        sock = plain
                        if scheme == "https":
                            context = _context(True)
                            sock = _tls_handshake(context, plain, host, deadline)
                            try:
                                data["tls"] = _tls_details(
                                    sock, "verified_connection", deadline
                                )
                            except BaseException:
                                sock.close()
                                raise
                            result["truncated"] |= data["tls"]["truncated"]
                        try:
                            _set_io_timeout(sock, deadline)
                            sock.sendall(
                                (
                                    f"{method} {origin} HTTP/1.1\r\n"
                                    f"Host: {display}\r\n"
                                    "User-Agent: netrecon-mcp-http-check\r\n"
                                    "Accept-Encoding: identity\r\n"
                                    "Connection: close\r\n\r\n"
                                ).encode("ascii")
                            )
                            status, headers, locations = _read_headers(sock, deadline)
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
                    with _connect(ip, connect_port, deadline) as diagnostic:
                        with _deadline_watchdog(diagnostic, deadline):
                            context = _context(False)
                            with _tls_handshake(context, diagnostic, host, deadline) as ds:
                                data["tls"] = _tls_details(
                                    ds, "unverified_diagnostic_connection", deadline
                                )
                                result["truncated"] |= data["tls"]["truncated"]
                except (CommandTimeoutError, socket.timeout, TimeoutError):
                    raise
                except Exception:
                    _remaining(deadline)
                raise ValueError("TLS verification failed")
            data.update(status_code=status, headers=headers)
            if status not in (301, 302, 303, 307, 308) or max_redirects == 0:
                result["ok"] = True
                break
            if len(locations) != 1:
                raise ValueError("Invalid redirect")
            location = locations[0]
            if not location or any(ord(c) <= 32 or ord(c) >= 127 for c in location) or "\\" in location or "#" in location:
                raise ValueError("Invalid redirect")
            scheme_match = re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", location)
            if scheme_match:
                parsed_location = urlsplit(location)
                if (parsed_location.scheme.lower() not in ("http", "https")
                        or not location[scheme_match.end():].startswith("//")
                        or not parsed_location.hostname):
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
    except TargetValidationError:
        result["error"] = {"code": "INVALID_INPUT", "message": "Invalid tool input"}
    except TargetDeniedError:
        result["error"] = {"code": "TARGET_DENIED", "message": "Target denied"}
    except TargetResolutionError:
        result["error"] = {"code": "RESOLUTION_FAILED", "message": "Target resolution failed"}
    except BusyError:
        result["error"] = {"code": "BUSY", "message": "Server busy"}
    except (CommandTimeoutError, socket.timeout, TimeoutError):
        result["error"] = {"code": "TIMEOUT", "message": "HTTP check timed out"}
    except (OSError, ValueError, ssl.SSLError):
        result["error"] = {"code": "TOOL_FAILED", "message": "HTTP check failed"}
    except Exception:
        result["error"] = {"code": "INTERNAL_ERROR", "message": "Internal error"}
    data["elapsed_ms"] = int((time.monotonic() - start) * 1000)
    if len(json.dumps(result, ensure_ascii=True).encode("utf-8")) > 32768:
        result.update(ok=False, truncated=True, error={"code": "TOOL_FAILED", "message": "HTTP result too large"})
        data.update(headers=[], tls=None)
    return result
