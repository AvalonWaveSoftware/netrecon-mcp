"""Comprehensive offline unit and abuse tests for http_check (§17 T-35..T-44, V-55..V-67)."""

from __future__ import annotations

import asyncio
import importlib
import importlib.util
import ipaddress
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import threading
import time
import types
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Self

import pytest

from netrecon_mcp import http_check
from netrecon_mcp import tools as tools_mod
from netrecon_mcp.config import load_config
from netrecon_mcp.http_check import _parse_url, run_http_check
from netrecon_mcp.runner import ConcurrencyLimiter
from netrecon_mcp.sanitize import sanitize_single_line
from netrecon_mcp.schemas import (
    HTTP_CHECK_OUTPUT_SCHEMA,
    TOOL_INPUT_SCHEMAS,
    TOOL_NAMES,
    TOOL_OUTPUT_SCHEMA,
    InputValidationError,
    validate_tool_input,
)
from netrecon_mcp.targets import TargetValidationError
from netrecon_mcp.tools import execute_tool

TEST_SERVER_IP = "198.51.100.1"
TEST_SERVER_ALLOWED = load_config({"MCP_ALLOWED_CIDRS": f"{TEST_SERVER_IP}/32"}).allowed_cidrs
_TEST_SERVER_PORTS: set[int] = set()
_TEST_SERVER_PORTS_LOCK = threading.Lock()


@pytest.fixture(autouse=True)
def _route_test_server_ip(monkeypatch: pytest.MonkeyPatch) -> None:
    """Route TEST_SERVER_IP connections for active ephemeral local servers to 127.0.0.1 after egress validation."""
    orig_connect = http_check._connect

    def _routed_connect(ip: str, port: int, deadline: float, cancel_event: Any = None) -> socket.socket:
        with _TEST_SERVER_PORTS_LOCK:
            is_local_test = ip == TEST_SERVER_IP and port in _TEST_SERVER_PORTS
        if is_local_test:
            return orig_connect("127.0.0.1", port, deadline, cancel_event)
        return orig_connect(ip, port, deadline, cancel_event)

    monkeypatch.setattr(http_check, "_connect", _routed_connect)

BROAD_ALLOWED_CIDRS = (
    ipaddress.ip_network("0.0.0.0/0"),
    ipaddress.ip_network("::/0"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fd00:ec2::254/128"),
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("64:ff9b:1::/48"),
    ipaddress.ip_network("2002::/16"),
    ipaddress.ip_network("2001::/32"),
    ipaddress.ip_network("::ffff:0:0/96"),
)


@dataclass
class RecordedRequest:
    method: str
    target: str
    headers: dict[str, str]
    raw: bytes


def _parse_raw_http_request(raw: bytes) -> RecordedRequest:
    head = raw.split(b"\r\n\r\n", 1)[0].decode("latin-1", errors="replace")
    lines = head.split("\r\n")
    parts = lines[0].split(" ") if lines else []
    method = parts[0] if len(parts) >= 1 else ""
    target = parts[1] if len(parts) >= 2 else ""
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return RecordedRequest(method=method, target=target, headers=headers, raw=raw)


class _LocalTestServer:
    """Ephemeral 127.0.0.1 raw HTTP/HTTPS server for deterministic offline tests."""

    def __init__(
        self,
        handler: Callable[[socket.socket, RecordedRequest, int], None],
        *,
        ssl_context: ssl.SSLContext | None = None,
        read_request: bool = True,
        raw_accept_handler: Callable[[socket.socket, int], None] | None = None,
    ) -> None:
        self._handler = handler
        self._ssl_context = ssl_context
        self._read_request = read_request
        self._raw_accept_handler = raw_accept_handler
        self._stop = threading.Event()
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._conn_threads: set[threading.Thread] = set()
        self._lock = threading.Lock()
        self.port = 0
        self.connections = 0
        self.requests: list[RecordedRequest] = []
        self.sni_hostnames: list[str | None] = []

        if self._ssl_context is not None:
            def _record_sni(_ssl_sock: Any, server_name: str | None, _ctx: Any) -> None:
                with self._lock:
                    self.sni_hostnames.append(server_name)

            self._ssl_context.sni_callback = _record_sni

    def __enter__(self) -> Self:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", 0))
        sock.listen(16)
        sock.settimeout(0.05)
        self.port = int(sock.getsockname()[1])
        with _TEST_SERVER_PORTS_LOCK:
            _TEST_SERVER_PORTS.add(self.port)
        self._sock = sock
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self._stop.set()
        with _TEST_SERVER_PORTS_LOCK:
            _TEST_SERVER_PORTS.discard(self.port)
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
        if self._thread is not None:
            self._thread.join(timeout=2.0)

    def reset_recorded(self) -> None:
        with self._lock:
            threads = list(self._conn_threads)
        for t in threads:
            t.join(timeout=2.0)
        with self._lock:
            self.sni_hostnames.clear()
            self.requests.clear()

    def _serve(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                conn, _addr = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            with self._lock:
                self.connections += 1
                conn_idx = self.connections
                t = threading.Thread(
                    target=self._handle_conn, args=(conn, conn_idx), daemon=True
                )
                self._conn_threads.add(t)
                t.start()

    def _handle_conn(self, conn: socket.socket, conn_idx: int) -> None:
        active: socket.socket = conn
        try:
            active.settimeout(3.0)
            if self._raw_accept_handler is not None:
                self._raw_accept_handler(active, conn_idx)
                return
            if self._ssl_context is not None:
                try:
                    active = self._ssl_context.wrap_socket(conn, server_side=True)
                except (ssl.SSLError, OSError):
                    return
            raw = bytearray()
            if self._read_request:
                while b"\r\n\r\n" not in raw and len(raw) < 16384:
                    chunk = active.recv(4096)
                    if not chunk:
                        break
                    raw.extend(chunk)
                if not raw:
                    return
            req = _parse_raw_http_request(bytes(raw))
            with self._lock:
                self.requests.append(req)
            self._handler(active, req, conn_idx)
        except (OSError, ssl.SSLError):
            pass
        finally:
            try:
                active.close()
            except OSError:
                pass
            with self._lock:
                self._conn_threads.discard(threading.current_thread())


def _send_bytes(payload: bytes) -> Callable[[socket.socket, RecordedRequest, int], None]:
    def _handler(conn: socket.socket, _req: RecordedRequest, _idx: int) -> None:
        conn.sendall(payload)

    return _handler


def _has_real_cryptography() -> bool:
    mod = sys.modules.get("cryptography")
    if mod is not None and getattr(mod, "__spec__", None) is None:
        return False
    return importlib.util.find_spec("cryptography") is not None


def _generate_self_signed_cert(
    tmp_path: Path,
    *,
    common_name: str = "tls.example.test",
    dns_sans: tuple[str, ...] = ("tls.example.test", "alt.example.test"),
    ip_sans: tuple[str, ...] = ("127.0.0.1",),
) -> tuple[Path, Path]:
    """Generate a throwaway self-signed X.509 cert and private key at runtime (zero hardcoded keys)."""
    cert_path = tmp_path / "ephemeral_cert.pem"
    key_path = tmp_path / "ephemeral_key.pem"

    if _has_real_cryptography():
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID

        key = ec.generate_private_key(ec.SECP256R1())
        subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
        now = datetime.now(UTC)
        san_entries: list[x509.GeneralName] = [x509.DNSName(name) for name in dns_sans]
        san_entries.extend(x509.IPAddress(ipaddress.ip_address(ip)) for ip in ip_sans)
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
            .sign(key, hashes.SHA256())
        )
        key_path.write_bytes(
            key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
        os.chmod(key_path, 0o600)
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        return cert_path, key_path

    # Fallback on host environments without python3-cryptography: use system OpenSSL.
    san_tokens = [f"DNS:{name}" for name in dns_sans] + [f"IP:{ip}" for ip in ip_sans]
    subprocess.run(
        [
            "/usr/bin/openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            str(key_path),
            "-out",
            str(cert_path),
            "-days",
            "1",
            "-subj",
            f"/CN={common_name}",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            f"subjectAltName={','.join(san_tokens)}",
        ],
        check=True,
        capture_output=True,
    )
    os.chmod(key_path, 0o600)
    return cert_path, key_path


def _ensure_x509_parser(monkeypatch: pytest.MonkeyPatch) -> None:
    """Use real cryptography.x509 when installed; otherwise shim DER parsing via /usr/bin/openssl."""
    if _has_real_cryptography():
        return

    class _ExtensionNotFound(Exception):
        pass

    class _SubjectAlternativeName:
        pass

    @dataclass
    class _Name:
        _rfc4514: str

        def rfc4514_string(self) -> str:
            return self._rfc4514

    @dataclass
    class _SanEntry:
        value: str

    @dataclass
    class _Ext:
        value: list[_SanEntry]

    class _Extensions:
        def __init__(self, sans: list[str]) -> None:
            self._sans = sans

        def get_extension_for_class(self, cls: Any) -> _Ext:
            if cls is _SubjectAlternativeName and self._sans:
                return _Ext([_SanEntry(v) for v in self._sans])
            raise _ExtensionNotFound("Extension not found")

    @dataclass
    class _Cert:
        subject: _Name
        issuer: _Name
        extensions: _Extensions
        not_valid_before_utc: datetime
        not_valid_after_utc: datetime

    def _parse_openssl_time(raw: str) -> datetime:
        return datetime.strptime(raw.strip(), "%b %d %H:%M:%S %Y %Z").replace(tzinfo=UTC)

    def _load_der_x509_certificate(der: bytes) -> _Cert:
        proc = subprocess.run(
            [
                "/usr/bin/openssl",
                "x509",
                "-inform",
                "DER",
                "-noout",
                "-subject",
                "-issuer",
                "-dates",
                "-ext",
                "subjectAltName",
                "-nameopt",
                "RFC2253",
            ],
            input=der,
            check=True,
            capture_output=True,
        )
        lines = proc.stdout.decode("utf-8", errors="replace").splitlines()
        subject = ""
        issuer = ""
        not_before = datetime.now(UTC)
        not_after = datetime.now(UTC)
        sans: list[str] = []
        in_san = False
        for line in lines:
            if line.startswith("subject="):
                subject = line[len("subject=") :].strip()
                in_san = False
            elif line.startswith("issuer="):
                issuer = line[len("issuer=") :].strip()
                in_san = False
            elif line.startswith("notBefore="):
                not_before = _parse_openssl_time(line[len("notBefore=") :])
                in_san = False
            elif line.startswith("notAfter="):
                not_after = _parse_openssl_time(line[len("notAfter=") :])
                in_san = False
            elif "Subject Alternative Name:" in line:
                in_san = True
            elif in_san and line.strip():
                for part in line.strip().split(","):
                    entry = part.strip()
                    for prefix in ("DNS:", "IP Address:", "IP:"):
                        if entry.startswith(prefix):
                            sans.append(entry[len(prefix) :].strip())
                            break
        return _Cert(
            subject=_Name(subject),
            issuer=_Name(issuer),
            extensions=_Extensions(sans),
            not_valid_before_utc=not_before,
            not_valid_after_utc=not_after,
        )

    crypto_mod = types.ModuleType("cryptography")
    x509_mod = types.ModuleType("cryptography.x509")
    x509_mod.ExtensionNotFound = _ExtensionNotFound  # type: ignore[attr-defined]
    x509_mod.SubjectAlternativeName = _SubjectAlternativeName  # type: ignore[attr-defined]
    x509_mod.load_der_x509_certificate = _load_der_x509_certificate  # type: ignore[attr-defined]
    crypto_mod.x509 = x509_mod  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "cryptography", crypto_mod)
    monkeypatch.setitem(sys.modules, "cryptography.x509", x509_mod)


def _assert_http_check_envelope_shape(result: dict[str, Any]) -> None:
    """Assert result strictly conforms to HTTP_CHECK_OUTPUT_SCHEMA structure."""
    expected_top = set(HTTP_CHECK_OUTPUT_SCHEMA["required"])
    assert set(result.keys()) == expected_top
    assert isinstance(result["ok"], bool)
    assert result["tool"] == "http_check"
    assert result["exit_code"] is None
    assert result["stdout"] == ""
    assert result["stderr"] == ""
    assert isinstance(result["truncated"], bool)
    assert result["untrusted_output"] is True
    if result["ok"]:
        assert result["error"] is None
    else:
        assert isinstance(result["error"], dict)
        assert set(result["error"].keys()) == {"code", "message"}

    data = result["data"]
    assert isinstance(data, dict)
    assert set(data.keys()) == {
        "status_code",
        "headers",
        "final_url",
        "elapsed_ms",
        "redirects_followed",
        "tls",
    }
    assert isinstance(data["elapsed_ms"], int)
    assert isinstance(data["redirects_followed"], int)
    assert isinstance(data["headers"], list)
    for item in data["headers"]:
        assert set(item.keys()) == {"name", "value"}
        assert isinstance(item["name"], str)
        assert isinstance(item["value"], str)


# ---------------------------------------------------------------------------
# (a) Schema & input validation (V-55 / T-35)
# ---------------------------------------------------------------------------


def test_http_check_schema_bounds_and_existing_five_tools_unchanged() -> None:
    """V-55: http_check schema enforces strict bounds; existing 5 tools keep 253-char limits."""
    assert len(TOOL_NAMES) == 6
    assert "http_check" in TOOL_NAMES

    for legacy_tool, field in (
        ("ping", "target"),
        ("nmap_scan", "target"),
        ("dig_lookup", "name"),
        ("whois_lookup", "domain"),
        ("tracepath", "target"),
    ):
        schema = TOOL_INPUT_SCHEMAS[legacy_tool]
        assert schema["additionalProperties"] is False
        assert schema["properties"][field]["minLength"] == 1
        assert schema["properties"][field]["maxLength"] == 253

    http_schema = TOOL_INPUT_SCHEMAS["http_check"]
    assert http_schema["additionalProperties"] is False
    assert set(http_schema["required"]) == {"url", "method"}
    assert http_schema["properties"]["url"] == {"type": "string", "minLength": 1, "maxLength": 2048}
    assert http_schema["properties"]["method"] == {"type": "string", "enum": ["GET", "HEAD"]}
    assert http_schema["properties"]["timeout_s"] == {
        "type": "integer",
        "minimum": 1,
        "maximum": 20,
        "default": 10,
    }
    assert http_schema["properties"]["max_redirects"] == {
        "type": "integer",
        "minimum": 0,
        "maximum": 3,
        "default": 0,
    }

    # Exact 2048-char URL accepted; 2049-char rejected.
    prefix = "https://example.com/"
    url_2048 = prefix + "a" * (2048 - len(prefix))
    assert len(url_2048) == 2048
    validated = validate_tool_input("http_check", {"url": url_2048, "method": "GET"})
    assert validated == {
        "url": url_2048,
        "method": "GET",
        "timeout_s": 10,
        "max_redirects": 0,
    }

    url_2049 = url_2048 + "a"
    assert len(url_2049) == 2049
    with pytest.raises(InputValidationError):
        validate_tool_input("http_check", {"url": url_2049, "method": "GET"})

    direct_2049 = run_http_check(url_2049, "GET")
    _assert_http_check_envelope_shape(direct_2049)
    assert direct_2049["ok"] is False
    assert direct_2049["error"]["code"] == "TARGET_DENIED"


@pytest.mark.parametrize(
    "bad_args",
    [
        {},
        {"url": "https://example.com/"},
        {"method": "GET"},
        {"url": "", "method": "GET"},
        {"url": 123, "method": "GET"},
        {"url": "https://example.com/", "method": "POST"},
        {"url": "https://example.com/", "method": "PUT"},
        {"url": "https://example.com/", "method": "DELETE"},
        {"url": "https://example.com/", "method": "OPTIONS"},
        {"url": "https://example.com/", "method": "get"},
        {"url": "https://example.com/", "method": "head"},
        {"url": "https://example.com/", "method": "GET", "timeout_s": 0},
        {"url": "https://example.com/", "method": "GET", "timeout_s": -1},
        {"url": "https://example.com/", "method": "GET", "timeout_s": 21},
        {"url": "https://example.com/", "method": "GET", "timeout_s": True},
        {"url": "https://example.com/", "method": "GET", "timeout_s": False},
        {"url": "https://example.com/", "method": "GET", "timeout_s": 5.0},
        {"url": "https://example.com/", "method": "GET", "timeout_s": "5"},
        {"url": "https://example.com/", "method": "GET", "max_redirects": -1},
        {"url": "https://example.com/", "method": "GET", "max_redirects": 4},
        {"url": "https://example.com/", "method": "GET", "max_redirects": True},
        {"url": "https://example.com/", "method": "GET", "max_redirects": False},
        {"url": "https://example.com/", "method": "GET", "max_redirects": 1.0},
        {"url": "https://example.com/", "method": "GET", "max_redirects": "1"},
        {"url": "https://example.com/", "method": "GET", "extra": "nope"},
        {"url": "https://example.com/", "method": "GET", "headers": {}},
    ],
)
def test_http_check_rejects_invalid_schema_inputs(bad_args: dict[str, Any]) -> None:
    """V-55: Invalid methods, out-of-range ints, bool-as-int, and unknown keys are rejected."""
    with pytest.raises(InputValidationError):
        validate_tool_input("http_check", bad_args)


@pytest.mark.parametrize(
    ("method", "timeout_s", "max_redirects"),
    [
        ("POST", 10, 0),
        ("GET", 0, 0),
        ("GET", 21, 0),
        ("GET", True, 0),
        ("GET", False, 0),
        ("GET", 10, -1),
        ("GET", 10, 4),
        ("GET", 10, True),
        ("GET", 10, False),
    ],
)
def test_run_http_check_direct_rejects_invalid_params(
    method: Any, timeout_s: Any, max_redirects: Any
) -> None:
    """V-55: run_http_check enforces parameter validation directly even without validate_tool_input."""
    res = run_http_check("http://127.0.0.1/", method, timeout_s=timeout_s, max_redirects=max_redirects)
    _assert_http_check_envelope_shape(res)
    assert res["ok"] is False
    assert res["error"]["code"] == "TARGET_DENIED"


# ---------------------------------------------------------------------------
# (b) URL syntax & port restriction (V-56 / T-36)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_url",
    [
        # Schemes
        "ftp://example.com/",
        "file:///etc/passwd",
        "gopher://example.com/",
        "javascript:alert(1)",
        "data:text/plain,hello",
        "ws://example.com/",
        "http:/example.com/",
        # Userinfo (@)
        "http://user@example.com/",
        "http://user:pass@example.com/",
        "https://@example.com/",
        # Unicode host
        "https://exämple.com/",
        "https://bücher.example/",
        "https://例え.jp/",
        # Percent in host
        "http://example%2ecom/",
        "http://127.0.0.%31/",
        "http://ex%61mple.com/",
        # Backslash
        "http://example.com\\evil.com/",
        "http://example.com/a\\b",
        "https://evil.com\\@example.com/",
        # Whitespace and controls
        " http://example.com/",
        "http://example.com/ ",
        "http://example.com/hello world",
        "http://example.com/\t",
        "http://example.com/\r\nX-Injected: 1",
        "http://example.com/\x00",
        "http://example.com/\x7f",
        # Percent-encoded controls & bad escapes in path/query
        "http://example.com/%0d%0a",
        "http://example.com/%00",
        "http://example.com/?q=%7f",
        "http://example.com/%zz",
        "http://example.com/%2",
        # Fragments
        "https://example.com/#frag",
        "http://example.com/path#",
        # Non-80/443 or mismatched ports
        "http://example.com:8080/",
        "http://example.com:443/",
        "https://example.com:80/",
        "https://example.com:8443/",
        "http://example.com:0/",
        "http://example.com:65536/",
        "http://example.com:/",
        "http://[::1]:8080/",
        "https://[2606:2800:220:1:248:1893:25c8:1946]:8443/",
        # Unbracketed IPv6 & IPv6 zone IDs & malformed brackets
        "http://::1/",
        "http://2606:2800:220:1:248:1893:25c8:1946/",
        "http://[fe80::1%25eth0]/",
        "http://[fe80::1%eth0]/",
        "http://[::1%25lo]/",
        "http:///path",
        "http://[::1/",
        "http://::1]/",
        "http://[127.0.0.1]/",
    ],
)
def test_http_check_rejects_malformed_urls_and_non_standard_ports(bad_url: str) -> None:
    """V-56 / CWE-113: Malformed URLs, userinfo, unicode/percent hosts, fragments, and non-80/443 ports rejected."""
    with pytest.raises(TargetValidationError):
        _parse_url(bad_url)

    res = run_http_check(bad_url, "GET", allowed_cidrs=BROAD_ALLOWED_CIDRS)
    _assert_http_check_envelope_shape(res)
    assert res["ok"] is False
    assert res["error"]["code"] == "TARGET_DENIED"


def test_http_check_accepts_ascii_alabel_and_canonical_bracketed_ipv6() -> None:
    """V-56: Accept valid ASCII A-label (xn--...) and bracketed canonical IPv6 URLs."""
    scheme, host, display, port, origin, base, full = _parse_url(
        "https://xn--bcher-kva.example:443/path?k=v%201"
    )
    assert scheme == "https"
    assert host == "xn--bcher-kva.example"
    assert display == "xn--bcher-kva.example"
    assert port == 443
    assert origin == "/path?k=v%201"
    assert base == "https://xn--bcher-kva.example/path"
    assert full == "https://xn--bcher-kva.example/path?k=v%201"

    v6_scheme, v6_host, v6_display, v6_port, v6_origin, v6_base, _ = _parse_url(
        "http://[2606:2800:220:1:248:1893:25c8:1946]:80/status"
    )
    assert v6_scheme == "http"
    assert v6_host == "2606:2800:220:1:248:1893:25c8:1946"
    assert v6_display == "[2606:2800:220:1:248:1893:25c8:1946]"
    assert v6_port == 80
    assert v6_origin == "/status"
    assert v6_base == "http://[2606:2800:220:1:248:1893:25c8:1946]/status"

    # End-to-end local check with ASCII A-label host pinned to TEST_SERVER_IP.
    resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n"
    with _LocalTestServer(_send_bytes(resp)) as srv:
        res = run_http_check(
            "http://xn--bcher-kva.example/alabel",
            "GET",
            allowed_cidrs=TEST_SERVER_ALLOWED,
            resolver=lambda name: [TEST_SERVER_IP] if name == "xn--bcher-kva.example" else [],
            _port_override=srv.port,
        )
        _assert_http_check_envelope_shape(res)
        assert res["ok"] is True
        assert res["data"]["status_code"] == 200
        assert srv.requests[0].headers["host"] == "xn--bcher-kva.example"


# ---------------------------------------------------------------------------
# (c) SSRF & HTTP-only hard denies (V-57 / T-37)
# ---------------------------------------------------------------------------


HTTP_HARD_DENY_TARGETS = [
    "169.254.169.254",
    "169.254.0.1",
    "169.254.255.254",
    "169.254.169.253",
    "169.254.170.2",
    "0.0.0.1",
    "255.255.255.255",
    "fe80::1",
    "febf::1234",
    "fd00:ec2::254",
    "::ffff:169.254.169.254",
    "::ffff:169.254.1.2",
    "64:ff9b::169.254.169.254",
    "64:ff9b::169.254.0.1",
    "64:ff9b:1::1",
    "64:ff9b:1::169.254.169.254",
    "2002:a9fe:a9fe::1",  # 6to4 -> 169.254.169.254
    "2001:0000:0000:0000:0000:ffff:5601:5601",  # Teredo -> 169.254.169.254
    "::169.254.169.254",  # deprecated IPv4-compatible IPv6
]


@pytest.mark.parametrize("target_ip", HTTP_HARD_DENY_TARGETS)
def test_http_check_hard_denies_ssrf_targets_even_with_broad_allowed_cidrs(
    monkeypatch: pytest.MonkeyPatch, target_ip: str
) -> None:
    """V-57 / CWE-918: Link-local, metadata, NAT64, 6to4, Teredo, IPv4-mapped metadata ALWAYS denied."""
    connect_called = False

    def spy_connect(*args: Any, **kwargs: Any) -> Any:
        nonlocal connect_called
        connect_called = True
        raise AssertionError("Should never open a socket to a denied IP")

    monkeypatch.setattr(http_check, "_connect", spy_connect)

    # 1. Literal URL form
    host_part = f"[{target_ip}]" if ":" in target_ip else target_ip
    lit_res = run_http_check(
        f"http://{host_part}/latest/meta-data/",
        "GET",
        allowed_cidrs=BROAD_ALLOWED_CIDRS,
    )
    _assert_http_check_envelope_shape(lit_res)
    assert lit_res["ok"] is False
    assert lit_res["error"]["code"] == "TARGET_DENIED"

    # 2. DNS-resolved form
    dns_res = run_http_check(
        "http://metadata.example.test/latest/meta-data/",
        "GET",
        allowed_cidrs=BROAD_ALLOWED_CIDRS,
        resolver=lambda _name: [target_ip],
    )
    _assert_http_check_envelope_shape(dns_res)
    assert dns_res["ok"] is False
    assert dns_res["error"]["code"] == "TARGET_DENIED"
    assert connect_called is False


@pytest.mark.parametrize(
    "target_ip",
    [
        "127.0.0.1",
        "::1",
        "::ffff:127.0.0.1",
        "64:ff9b::127.0.0.1",
        "2002:7f00:0001::1",  # 6to4 -> 127.0.0.1
        "2001:0000:0000:0000:0000:ffff:80ff:fffe",  # Teredo -> 127.0.0.1
    ],
)
def test_http_check_denies_loopback_and_embedded_private_ips_under_default_and_v6_broad_cidrs(
    monkeypatch: pytest.MonkeyPatch, target_ip: str
) -> None:
    """V-57 / SR-79: Loopback and IPv6-embedded loopback denied under default, ::/0, and broad allowed_cidrs."""
    monkeypatch.setattr(
        http_check,
        "_connect",
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError("Must not connect")),
    )
    for allowed in (
        (),
        (ipaddress.ip_network("::/0"),),
        (ipaddress.ip_network("0.0.0.0/0"), ipaddress.ip_network("::/0")),
    ):
        res = run_http_check(
            "http://private.example.test/",
            "GET",
            allowed_cidrs=allowed,
            resolver=lambda _name: [target_ip],
        )
        _assert_http_check_envelope_shape(res)
        assert res["ok"] is False
        assert res["error"]["code"] == "TARGET_DENIED"


@pytest.mark.parametrize("target_ip", ["10.0.0.1", "192.168.1.1", "::ffff:10.0.0.1"])
def test_http_check_denies_private_and_embedded_private_ips_under_v6_only_allowed_cidrs(
    monkeypatch: pytest.MonkeyPatch, target_ip: str
) -> None:
    """V-57: Private IPv4 and IPv4-mapped private IPv6 denied when restricted to ::/0."""
    monkeypatch.setattr(
        http_check,
        "_connect",
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError("Must not connect")),
    )
    res = run_http_check(
        "http://private.example.test/",
        "GET",
        allowed_cidrs=(ipaddress.ip_network("::/0"),),
        resolver=lambda _name: [target_ip],
    )
    _assert_http_check_envelope_shape(res)
    assert res["ok"] is False
    assert res["error"]["code"] == "TARGET_DENIED"


# ---------------------------------------------------------------------------
# (d) DNS rebinding / IP pinning (V-58 / T-38)
# ---------------------------------------------------------------------------


def test_http_check_dns_pinning_holds_and_sets_host_header(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """V-58 / CWE-350: Resolver called once per hop; socket connects to pinned IP with Host header."""
    connected_ips: list[str] = []
    real_connect = http_check._connect

    def spy_connect(ip: str, port: int, deadline: float, cancel_event: Any = None) -> socket.socket:
        connected_ips.append(ip)
        return real_connect(ip, port, deadline, cancel_event)

    monkeypatch.setattr(http_check, "_connect", spy_connect)

    call_count = 0

    def rebinding_resolver(_host: str) -> list[str]:
        nonlocal call_count
        call_count += 1
        if call_count == 1:
            return [TEST_SERVER_IP]
        return ["169.254.169.254"]

    resp = b"HTTP/1.1 200 OK\r\nX-Pinned: yes\r\n\r\n"
    with _LocalTestServer(_send_bytes(resp)) as srv:
        res = run_http_check(
            "http://pinned.example.test/check",
            "GET",
            allowed_cidrs=TEST_SERVER_ALLOWED,
            resolver=rebinding_resolver,
            _port_override=srv.port,
        )
        _assert_http_check_envelope_shape(res)
        assert res["ok"] is True
        assert call_count == 1
        assert connected_ips == [TEST_SERVER_IP]
        assert len(srv.requests) == 1
        assert srv.requests[0].headers["host"] == "pinned.example.test"
        assert srv.requests[0].target == "/check"


def test_http_check_rejects_dns_rebind_on_redirect_hop() -> None:
    """V-58: If DNS rebinds to metadata IP between redirect hops, second hop is denied."""
    calls = 0

    def rebinding_resolver(_host: str) -> list[str]:
        nonlocal calls
        calls += 1
        return [TEST_SERVER_IP] if calls == 1 else ["169.254.169.254"]

    resp = b"HTTP/1.1 302 Found\r\nLocation: /second\r\n\r\n"
    with _LocalTestServer(_send_bytes(resp)) as srv:
        res = run_http_check(
            "http://rebind.example.test/first",
            "GET",
            max_redirects=1,
            allowed_cidrs=TEST_SERVER_ALLOWED,
            resolver=rebinding_resolver,
            _port_override=srv.port,
        )
        _assert_http_check_envelope_shape(res)
        assert res["ok"] is False
        assert res["error"]["code"] == "TARGET_DENIED"
        assert calls == 2
        assert srv.connections == 1


def test_http_check_dns_answer_cap_and_mixed_answer_rejection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """V-58 / NR-K-L7: Reject >32 DNS answers and reject any mixed allowed+denied answer set."""
    resp = b"HTTP/1.1 200 OK\r\n\r\n"
    with _LocalTestServer(_send_bytes(resp)) as srv:
        # Exactly 32 answers succeeds.
        res_32 = run_http_check(
            "http://many32.example.test/",
            "HEAD",
            allowed_cidrs=TEST_SERVER_ALLOWED,
            resolver=lambda _h: [TEST_SERVER_IP] * 32,
            _port_override=srv.port,
        )
        assert res_32["ok"] is True

        # 33 answers fails with TARGET_DENIED.
        res_33 = run_http_check(
            "http://many33.example.test/",
            "HEAD",
            allowed_cidrs=TEST_SERVER_ALLOWED,
            resolver=lambda _h: [TEST_SERVER_IP] * 33,
            _port_override=srv.port,
        )
        _assert_http_check_envelope_shape(res_33)
        assert res_33["ok"] is False
        assert res_33["error"]["code"] == "TARGET_DENIED"

    # Mixed allowed + self-protected answer sets must fail with TARGET_DENIED and zero sockets.
    monkeypatch.setattr(
        http_check,
        "_connect",
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError("Must not connect on mixed DNS")),
    )
    for mixed_answers in (
        ["93.184.216.34", "169.254.169.254"],
        ["93.184.216.34", "127.0.0.1"],
        ["93.184.216.34", "fe80::1"],
        ["93.184.216.34", "::ffff:127.0.0.1"],
    ):
        res_mixed = run_http_check(
            "http://mixed.example.test/",
            "GET",
            allowed_cidrs=(),
            resolver=lambda _h, ans=mixed_answers: ans,
        )
        _assert_http_check_envelope_shape(res_mixed)
        assert res_mixed["ok"] is False
        assert res_mixed["error"]["code"] == "TARGET_DENIED"

    # Mixed public + out-of-scope private answer denied when allowed_cidrs is configured.
    res_scoped = run_http_check(
        "http://mixed-scoped.example.test/",
        "GET",
        allowed_cidrs=(ipaddress.ip_network("93.184.216.0/24"),),
        resolver=lambda _h: ["93.184.216.34", "10.0.0.1"],
    )
    _assert_http_check_envelope_shape(res_scoped)
    assert res_scoped["ok"] is False
    assert res_scoped["error"]["code"] == "TARGET_DENIED"


# ---------------------------------------------------------------------------
# (e) Redirects (V-59, V-60 / T-39, T-40)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("status_code", [301, 302, 303, 307, 308])
def test_http_check_max_redirects_zero_returns_3xx_as_ok(status_code: int) -> None:
    """V-59: max_redirects=0 returns 3xx response directly as ok=True without following."""
    resp = f"HTTP/1.1 {status_code} Redirect\r\nLocation: /next\r\n\r\n".encode("ascii")
    with _LocalTestServer(_send_bytes(resp)) as srv:
        res = run_http_check(
            f"http://{TEST_SERVER_IP}/start",
            "GET",
            max_redirects=0,
            allowed_cidrs=TEST_SERVER_ALLOWED,
            _port_override=srv.port,
        )
        _assert_http_check_envelope_shape(res)
        assert res["ok"] is True
        assert res["data"]["status_code"] == status_code
        assert res["data"]["redirects_followed"] == 0
        assert res["data"]["final_url"] == f"http://{TEST_SERVER_IP}/start"
        assert srv.connections == 1


@pytest.mark.parametrize("status_code", [301, 302, 303, 307, 308])
def test_http_check_follows_3xx_relative_and_scheme_relative_redirects(status_code: int) -> None:
    """V-59: Follows 301/302/303/307/308 including relative and scheme-relative Location headers."""

    def router(conn: socket.socket, req: RecordedRequest, _idx: int) -> None:
        if req.target == "/dir/start":
            conn.sendall(
                f"HTTP/1.1 {status_code} Redirect\r\nLocation: sub/mid\r\n\r\n".encode("ascii")
            )
        elif req.target == "/dir/sub/mid":
            conn.sendall(
                b"HTTP/1.1 302 Found\r\nLocation: //hop2.example.test/final\r\n\r\n"
            )
        elif req.target == "/final":
            conn.sendall(b"HTTP/1.1 200 OK\r\nX-Hop: final\r\n\r\n")
        else:
            conn.sendall(b"HTTP/1.1 404 Not Found\r\n\r\n")

    with _LocalTestServer(router) as srv:
        res = run_http_check(
            "http://hop1.example.test/dir/start",
            "GET",
            max_redirects=2,
            allowed_cidrs=TEST_SERVER_ALLOWED,
            resolver=lambda _h: [TEST_SERVER_IP],
            _port_override=srv.port,
        )
        _assert_http_check_envelope_shape(res)
        assert res["ok"] is True
        assert res["data"]["status_code"] == 200
        assert res["data"]["redirects_followed"] == 2
        assert res["data"]["final_url"] == "http://hop2.example.test/final"
        assert [r.headers["host"] for r in srv.requests] == [
            "hop1.example.test",
            "hop1.example.test",
            "hop2.example.test",
        ]


@pytest.mark.parametrize(
    ("location", "expected_code"),
    [
        ("http://169.254.169.254/latest/meta-data/", "TARGET_DENIED"),
        ("http://127.0.0.1/loopback", "TARGET_DENIED"),
        ("http://private.example.test/secret", "TARGET_DENIED"),
        (f"http://{TEST_SERVER_IP}:8080/nonstandard", "TOOL_FAILED"),
        ("file:///etc/passwd", "TOOL_FAILED"),
        ("ftp://example.com/file", "TOOL_FAILED"),
        (f"http://{TEST_SERVER_IP}/bad\\path", "TOOL_FAILED"),
        (f"http://{TEST_SERVER_IP}/has space", "TOOL_FAILED"),
    ],
)
def test_http_check_revalidates_every_redirect_hop(
    location: str, expected_code: str
) -> None:
    """V-60 / CWE-601 / CWE-918: Every redirect hop is re-validated against SSRF/port/scheme policy."""
    resp = f"HTTP/1.1 302 Found\r\nLocation: {location}\r\n\r\n".encode("ascii")

    def resolver(host: str) -> list[str]:
        if host == "private.example.test":
            return ["10.0.0.1"]
        return [TEST_SERVER_IP]

    with _LocalTestServer(_send_bytes(resp)) as srv:
        res = run_http_check(
            "http://start.example.test/go",
            "GET",
            max_redirects=2,
            allowed_cidrs=TEST_SERVER_ALLOWED,
            resolver=resolver,
            _port_override=srv.port,
        )
        _assert_http_check_envelope_shape(res)
        assert res["ok"] is False
        assert res["error"]["code"] == expected_code
        assert srv.connections == 1


def test_http_check_rejects_redirect_loops_multiple_locations_and_hop_limit_overflow() -> None:
    """V-60: Reject self/cycle loops, multiple Location headers, and return partial data on hop overflow."""
    # 1. Cycle loop: /a -> /b -> /a
    def loop_router(conn: socket.socket, req: RecordedRequest, _idx: int) -> None:
        nxt = "/b" if req.target == "/a" else "/a"
        conn.sendall(f"HTTP/1.1 302 Found\r\nLocation: {nxt}\r\n\r\n".encode("ascii"))

    with _LocalTestServer(loop_router) as srv:
        res_loop = run_http_check(
            f"http://{TEST_SERVER_IP}/a",
            "GET",
            max_redirects=3,
            allowed_cidrs=TEST_SERVER_ALLOWED,
            _port_override=srv.port,
        )
        _assert_http_check_envelope_shape(res_loop)
        assert res_loop["ok"] is False
        assert res_loop["error"]["code"] == "TOOL_FAILED"

    # 2. Multiple Location headers
    multi_loc = (
        b"HTTP/1.1 302 Found\r\n"
        b"Location: /one\r\n"
        b"Location: /two\r\n\r\n"
    )
    with _LocalTestServer(_send_bytes(multi_loc)) as srv:
        res_multi = run_http_check(
            f"http://{TEST_SERVER_IP}/start",
            "GET",
            max_redirects=2,
            allowed_cidrs=TEST_SERVER_ALLOWED,
            _port_override=srv.port,
        )
        _assert_http_check_envelope_shape(res_multi)
        assert res_multi["ok"] is False
        assert res_multi["error"]["code"] == "TOOL_FAILED"
        assert srv.connections == 1

    # 3. Hop-limit overflow returns TOOL_FAILED with partial data preserved
    def chain_router(conn: socket.socket, req: RecordedRequest, _idx: int) -> None:
        m = re.fullmatch(r"/hop(\d+)", req.target)
        n = int(m.group(1)) if m else 0
        conn.sendall(
            f"HTTP/1.1 302 Found\r\nLocation: /hop{n + 1}\r\nX-Hop-Num: {n}\r\n\r\n".encode("ascii")
        )

    with _LocalTestServer(chain_router) as srv:
        res_over = run_http_check(
            f"http://{TEST_SERVER_IP}/hop0",
            "GET",
            max_redirects=2,
            allowed_cidrs=TEST_SERVER_ALLOWED,
            _port_override=srv.port,
        )
        _assert_http_check_envelope_shape(res_over)
        assert res_over["ok"] is False
        assert res_over["error"]["code"] == "TOOL_FAILED"
        assert res_over["data"]["redirects_followed"] == 2
        assert res_over["data"]["status_code"] == 302
        assert res_over["data"]["final_url"] == f"http://{TEST_SERVER_IP}/hop2"
        assert any(h["name"] == "X-Hop-Num" and h["value"] == "2" for h in res_over["data"]["headers"])


# ---------------------------------------------------------------------------
# (f) Header bounds, sanitization & zero body (V-61, V-62, V-63 / T-41, T-42)
# ---------------------------------------------------------------------------


def test_http_check_header_size_count_line_and_obs_fold_bounds() -> None:
    """V-61 / CWE-400: Enforce 16 KiB raw header cap, 100-field cap, 8 KiB line cap, and reject obs-fold."""
    # 1. Exact 16384-byte raw header block passes; 16385 bytes rejected.
    status_line = b"HTTP/1.1 200 OK\r\n"
    pad_a = b"X-Pad-A: " + b"a" * 8000 + b"\r\n"
    pad_b = b"X-Pad-B: " + b"b" * 8000 + b"\r\n"
    prefix_c = b"X-Pad-C: "
    rem_exact = 16384 - len(status_line) - len(pad_a) - len(pad_b) - len(prefix_c) - 4
    exact_16k = status_line + pad_a + pad_b + prefix_c + (b"c" * rem_exact) + b"\r\n\r\n"
    assert len(exact_16k) == 16384
    over_16k = status_line + pad_a + pad_b + prefix_c + (b"c" * (rem_exact + 1)) + b"\r\n\r\n"
    assert len(over_16k) == 16385

    with _LocalTestServer(_send_bytes(exact_16k)) as srv:
        res_ok = run_http_check(
            f"http://{TEST_SERVER_IP}/", "GET", allowed_cidrs=TEST_SERVER_ALLOWED, _port_override=srv.port
        )
        assert res_ok["ok"] is True

    with _LocalTestServer(_send_bytes(over_16k)) as srv:
        res_over = run_http_check(
            f"http://{TEST_SERVER_IP}/", "GET", allowed_cidrs=TEST_SERVER_ALLOWED, _port_override=srv.port
        )
        assert res_over["ok"] is False
        assert res_over["error"]["code"] == "TOOL_FAILED"

    # 2. 100 header fields passes; 101 header fields rejected.
    h100 = b"HTTP/1.1 200 OK\r\n" + b"".join(f"X-H{i}: v\r\n".encode("ascii") for i in range(100)) + b"\r\n"
    h101 = b"HTTP/1.1 200 OK\r\n" + b"".join(f"X-H{i}: v\r\n".encode("ascii") for i in range(101)) + b"\r\n"
    with _LocalTestServer(_send_bytes(h100)) as srv:
        res_100 = run_http_check(
            f"http://{TEST_SERVER_IP}/", "GET", allowed_cidrs=TEST_SERVER_ALLOWED, _port_override=srv.port
        )
        assert res_100["ok"] is True
        assert len(res_100["data"]["headers"]) == 100

    with _LocalTestServer(_send_bytes(h101)) as srv:
        res_101 = run_http_check(
            f"http://{TEST_SERVER_IP}/", "GET", allowed_cidrs=TEST_SERVER_ALLOWED, _port_override=srv.port
        )
        assert res_101["ok"] is False
        assert res_101["error"]["code"] == "TOOL_FAILED"

    # 3. 8 KiB line cap rejected.
    long_line = b"HTTP/1.1 200 OK\r\nX-Long: " + b"x" * 8200 + b"\r\n\r\n"
    with _LocalTestServer(_send_bytes(long_line)) as srv:
        res_line = run_http_check(
            f"http://{TEST_SERVER_IP}/", "GET", allowed_cidrs=TEST_SERVER_ALLOWED, _port_override=srv.port
        )
        assert res_line["ok"] is False
        assert res_line["error"]["code"] == "TOOL_FAILED"

    # 4. obs-fold (leading space or tab continuation) rejected.
    for obs_fold in (
        b"HTTP/1.1 200 OK\r\nX-Fold: a\r\n continued\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nX-Fold: a\r\n\tcontinued\r\n\r\n",
        b"HTTP/1.1 200 OK\nX-Bare-LF: 1\n\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n",
    ):
        with _LocalTestServer(_send_bytes(obs_fold)) as srv:
            res_bad = run_http_check(
                f"http://{TEST_SERVER_IP}/", "GET", allowed_cidrs=TEST_SERVER_ALLOWED, _port_override=srv.port
            )
            assert res_bad["ok"] is False
            assert res_bad["error"]["code"] == "TOOL_FAILED"


def test_http_check_sanitization_redaction_zero_body_and_32k_result_cap() -> None:
    """V-62, V-63: Sanitize escapes/bidi, redact sensitive headers case-insensitively, return 0 body bytes, enforce 32 KiB result cap."""
    # 1. Direct sanitize_single_line checks for CR/LF, ANSI CSI, OSC, and bidi controls.
    dirty = "ok\x1b[31mred\x1b[0m\x1b]0;pwn\x07\x1b]2;title\x1b\\line1\r\nline2\u202erev\u2066iso\u200f\u061c"
    cleaned = sanitize_single_line(dirty)
    assert "\x1b" not in cleaned
    assert "\r" not in cleaned
    assert "\n" not in cleaned
    assert "\u202e" not in cleaned
    assert "\u2066" not in cleaned
    assert "\u200f" not in cleaned
    assert "\u061c" not in cleaned
    assert "okred" in cleaned

    # 2. Wire header containing raw ESC (0x1b) is rejected fail-closed.
    esc_wire = b"HTTP/1.1 200 OK\r\nX-Bad: \x1b[31mred\r\n\r\n"
    with _LocalTestServer(_send_bytes(esc_wire)) as srv:
        res_esc = run_http_check(
            f"http://{TEST_SERVER_IP}/", "GET", allowed_cidrs=TEST_SERVER_ALLOWED, _port_override=srv.port
        )
        assert res_esc["ok"] is False
        assert res_esc["error"]["code"] == "TOOL_FAILED"

    # 3. C1 CSI/OSC + tab sanitized, sensitive headers redacted case-insensitively, zero body returned.
    body_secret = b"SECRET_BODY_SENTINEL_NEVER_RETURN_" + b"Z" * 8192
    resp = (
        b"HTTP/1.1 200 OK\r\n"
        b"Set-Cookie: session=supersecret123; HttpOnly\r\n"
        b"set-cookie: sid=anothersecret456\r\n"
        b"WWW-Authenticate: Bearer realm=\"secret-realm\"\r\n"
        b"proxy-authenticate: Basic realm=\"proxy-secret\"\r\n"
        b"AUTHENTICATION-INFO: nextnonce=\"secret-nonce\"\r\n"
        b"X-Escape: safe\x9b31mcolor\x9b0m\x9d0;title\x9c\tvalue\r\n"
        b"Content-Type: text/html\r\n"
        + f"Content-Length: {len(body_secret)}\r\n\r\n".encode("ascii")
        + body_secret
    )
    with _LocalTestServer(_send_bytes(resp)) as srv:
        for method in ("GET", "HEAD"):
            res = run_http_check(
                f"http://{TEST_SERVER_IP}/page",
                method,
                allowed_cidrs=TEST_SERVER_ALLOWED,
                _port_override=srv.port,
            )
            _assert_http_check_envelope_shape(res)
            assert res["ok"] is True
            assert res["stdout"] == ""
            assert res["stderr"] == ""
            serialized = json.dumps(res)
            for secret_marker in (
                "supersecret123",
                "anothersecret456",
                "secret-realm",
                "proxy-secret",
                "secret-nonce",
                "SECRET_BODY_SENTINEL_NEVER_RETURN_",
            ):
                assert secret_marker not in serialized

            by_lower: dict[str, list[str]] = {}
            for hdr in res["data"]["headers"]:
                by_lower.setdefault(hdr["name"].lower(), []).append(hdr["value"])

            assert by_lower["set-cookie"] == ["[redacted]", "[redacted]"]
            assert by_lower["www-authenticate"] == ["[redacted]"]
            assert by_lower["proxy-authenticate"] == ["[redacted]"]
            assert by_lower["authentication-info"] == ["[redacted]"]
            assert by_lower["content-type"] == ["text/html"]
            assert by_lower["x-escape"] == ["safecolor value"]

    # 4. 32 KiB final JSON result cap: <16 KiB raw latin-1 headers (0xE9) expand >32 KiB in ASCII JSON.
    latin1_chunk = b"\xe9" * 3000
    resp_32k = (
        b"HTTP/1.1 200 OK\r\n"
        b"X-Big-1: " + latin1_chunk + b"\r\n"
        b"X-Big-2: " + latin1_chunk + b"\r\n\r\n"
    )
    assert len(resp_32k) < 16384
    with _LocalTestServer(_send_bytes(resp_32k)) as srv:
        res_big = run_http_check(
            f"http://{TEST_SERVER_IP}/big",
            "GET",
            allowed_cidrs=TEST_SERVER_ALLOWED,
            _port_override=srv.port,
        )
        _assert_http_check_envelope_shape(res_big)
        assert res_big["ok"] is False
        assert res_big["truncated"] is True
        assert res_big["error"]["code"] == "TOOL_FAILED"
        assert res_big["data"]["headers"] == []
        assert res_big["data"]["tls"] is None


# ---------------------------------------------------------------------------
# (g) Time cap / deadline enforcement & proxy env vars ignored (V-64, V-65 / T-43)
# ---------------------------------------------------------------------------


def test_http_check_enforces_deadline_on_hanging_slow_drip_and_slow_dns() -> None:
    """V-64 / CWE-400: Overall deadline bounds hanging servers, slow-drip headers, and slow DNS."""
    release = threading.Event()

    def slow_drip(conn: socket.socket, _req: RecordedRequest, _idx: int) -> None:
        for ch in b"HTTP/1.1 200 OK\r\nX-Slow: abcdefghij\r\n\r\n":
            if release.wait(timeout=0.25):
                return
            try:
                conn.sendall(bytes([ch]))
            except OSError:
                return

    try:
        with _LocalTestServer(slow_drip) as srv:
            started = time.monotonic()
            res = run_http_check(
                f"http://{TEST_SERVER_IP}/slow",
                "GET",
                timeout_s=1,
                allowed_cidrs=TEST_SERVER_ALLOWED,
                _port_override=srv.port,
            )
            elapsed = time.monotonic() - started
            _assert_http_check_envelope_shape(res)
            assert res["ok"] is False
            assert res["error"]["code"] == "TIMEOUT"
            assert elapsed < 3.5

        def slow_dns(_host: str) -> list[str]:
            release.wait(timeout=5.0)
            return [TEST_SERVER_IP]

        started_dns = time.monotonic()
        res_dns = run_http_check(
            "http://slow-dns.example.test/",
            "GET",
            timeout_s=1,
            allowed_cidrs=TEST_SERVER_ALLOWED,
            resolver=slow_dns,
        )
        elapsed_dns = time.monotonic() - started_dns
        _assert_http_check_envelope_shape(res_dns)
        assert res_dns["ok"] is False
        assert res_dns["error"]["code"] == "TIMEOUT"
        assert elapsed_dns < 3.5
    finally:
        release.set()


def test_http_check_ignores_proxy_environment_variables(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """V-65: HTTP_PROXY, HTTPS_PROXY, ALL_PROXY (upper and lower case) are completely ignored."""
    resp = b"HTTP/1.1 200 OK\r\nX-Direct: true\r\n\r\n"
    with (
        _LocalTestServer(_send_bytes(resp)) as target_srv,
        _LocalTestServer(_send_bytes(b"HTTP/1.1 500 Proxy Hit\r\n\r\n")) as trap_proxy,
    ):
        proxy_url = f"http://127.0.0.1:{trap_proxy.port}"
        for var in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
            monkeypatch.setenv(var, proxy_url)

        res = run_http_check(
            f"http://{TEST_SERVER_IP}/direct",
            "GET",
            allowed_cidrs=TEST_SERVER_ALLOWED,
            _port_override=target_srv.port,
        )
        _assert_http_check_envelope_shape(res)
        assert res["ok"] is True
        assert res["data"]["status_code"] == 200
        assert target_srv.connections == 1
        assert trap_proxy.connections == 0


# ---------------------------------------------------------------------------
# (h) TLS verification & diagnostic cert extraction (V-66 / T-44)
# ---------------------------------------------------------------------------


def test_http_check_tls_untrusted_diagnostic_vs_verified_and_downgrade(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """V-66 / CWE-295 / SC-8 / SC-13: Self-signed cert fails closed with diagnostic details; trusted cert verifies."""
    cert_path, key_path = _generate_self_signed_cert(
        tmp_path,
        common_name="tls.example.test",
        dns_sans=("tls.example.test", "alt.example.test"),
        ip_sans=(TEST_SERVER_IP,),
    )
    _ensure_x509_parser(monkeypatch)

    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    server_ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))

    def tls_router(conn: socket.socket, req: RecordedRequest, _idx: int) -> None:
        if req.target == "/downgrade":
            conn.sendall(
                b"HTTP/1.1 302 Found\r\nLocation: http://tls.example.test/plain\r\n\r\n"
            )
        else:
            conn.sendall(b"HTTP/1.1 200 OK\r\nX-TLS: ok\r\n\r\n")

    with _LocalTestServer(tls_router, ssl_context=server_ctx) as tls_srv:
        # 1. Untrusted / self-signed cert -> ok=False, TOOL_FAILED, diagnostic details populated!
        untrusted = run_http_check(
            "https://tls.example.test/check",
            "GET",
            allowed_cidrs=TEST_SERVER_ALLOWED,
            resolver=lambda _h: [TEST_SERVER_IP],
            _port_override=tls_srv.port,
        )
        _assert_http_check_envelope_shape(untrusted)
        assert untrusted["ok"] is False
        assert untrusted["error"]["code"] == "TOOL_FAILED"
        tls_info = untrusted["data"]["tls"]
        assert tls_info is not None
        assert tls_info["verification"] == "verification_failed"
        assert tls_info["details_source"] == "unverified_diagnostic_connection"
        assert tls_info["subject"] is not None and "tls.example.test" in tls_info["subject"]
        assert tls_info["issuer"] is not None and "tls.example.test" in tls_info["issuer"]
        assert "tls.example.test" in tls_info["sans"]
        assert "alt.example.test" in tls_info["sans"]
        assert tls_info["not_before"] is not None
        assert tls_info["not_after"] is not None
        assert tls_info["protocol"] is not None
        assert tls_info["cipher"] is not None
        assert "tls.example.test" in tls_srv.sni_hostnames

        # 2. Verified cert (load throwaway cert as trust anchor for verified=True context)
        real_context = http_check._context

        def trusted_context(verified: bool) -> ssl.SSLContext:
            if not verified:
                return real_context(False)
            ctx = ssl.create_default_context(cafile=str(cert_path))
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            return ctx

        monkeypatch.setattr(http_check, "_context", trusted_context)
        tls_srv.reset_recorded()

        verified_res = run_http_check(
            "https://tls.example.test/check",
            "GET",
            allowed_cidrs=TEST_SERVER_ALLOWED,
            resolver=lambda _h: [TEST_SERVER_IP],
            _port_override=tls_srv.port,
        )
        _assert_http_check_envelope_shape(verified_res)
        assert verified_res["ok"] is True
        assert verified_res["error"] is None
        assert verified_res["data"]["status_code"] == 200
        vtls = verified_res["data"]["tls"]
        assert vtls is not None
        assert vtls["verification"] == "verified"
        assert vtls["details_source"] == "verified_connection"
        assert vtls["subject"] is not None and "tls.example.test" in vtls["subject"]
        assert vtls["issuer"] is not None and "tls.example.test" in vtls["issuer"]
        assert "tls.example.test" in vtls["sans"]
        assert "alt.example.test" in vtls["sans"]
        assert vtls["not_before"] is not None
        assert vtls["not_after"] is not None
        assert vtls["protocol"] is not None
        assert vtls["cipher"] is not None
        assert tls_srv.sni_hostnames == ["tls.example.test"]
        assert tls_srv.requests[0].headers["host"] == "tls.example.test"

        # 3. Hostname mismatch against trusted CA still fails closed with diagnostic details.
        mismatch_res = run_http_check(
            "https://wrong-host.example.test/check",
            "GET",
            allowed_cidrs=TEST_SERVER_ALLOWED,
            resolver=lambda _h: [TEST_SERVER_IP],
            _port_override=tls_srv.port,
        )
        _assert_http_check_envelope_shape(mismatch_res)
        assert mismatch_res["ok"] is False
        assert mismatch_res["error"]["code"] == "TOOL_FAILED"
        assert mismatch_res["data"]["tls"]["verification"] == "verification_failed"
        assert mismatch_res["data"]["tls"]["details_source"] == "unverified_diagnostic_connection"

        # 4. HTTPS -> HTTP redirect downgrade rejected even with verified TLS.
        downgrade_res = run_http_check(
            "https://tls.example.test/downgrade",
            "GET",
            max_redirects=2,
            allowed_cidrs=TEST_SERVER_ALLOWED,
            resolver=lambda _h: [TEST_SERVER_IP],
            _port_override=tls_srv.port,
        )
        _assert_http_check_envelope_shape(downgrade_res)
        assert downgrade_res["ok"] is False
        assert downgrade_res["error"]["code"] == "TOOL_FAILED"


# ---------------------------------------------------------------------------
# (i) MCP server & execute_tool integration (V-67)
# ---------------------------------------------------------------------------


def test_mcp_server_list_tools_and_execute_tool_http_check_integration(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """V-67: MCP server lists 6 tools with HTTP_CHECK_OUTPUT_SCHEMA; execute_tool returns valid envelope."""
    # 1. Verify server.create_server registers all 6 tools including http_check with outputSchema.
    captured: dict[str, Any] = {}

    @dataclass
    class FakeTool:
        name: str
        description: str
        inputSchema: dict[str, Any]
        outputSchema: dict[str, Any] | None = None

    @dataclass
    class FakeTextContent:
        type: str
        text: str

    @dataclass
    class FakeCallToolResult:
        content: list[Any]
        structuredContent: dict[str, Any] | None = None
        isError: bool = False

    class FakeServer:
        def __init__(self, name: str) -> None:
            self.name = name
            self.list_tools_handler: Any = None
            self.call_tool_handler: Any = None
            captured["server"] = self

        def list_tools(self) -> Any:
            def decorator(fn: Any) -> Any:
                self.list_tools_handler = fn
                return fn

            return decorator

        def call_tool(self, *, validate_input: bool = True) -> Any:
            def decorator(fn: Any) -> Any:
                self.call_tool_handler = fn
                return fn

            return decorator

    for mod_name, attrs in (
        ("mcp", {}),
        ("mcp.server", {}),
        ("mcp.server.lowlevel", {"Server": FakeServer}),
        ("mcp.server.stdio", {"stdio_server": None}),
        ("mcp.server.streamable_http_manager", {"StreamableHTTPSessionManager": None}),
        ("mcp.server.transport_security", {"TransportSecuritySettings": None}),
        ("mcp.types", {"Tool": FakeTool, "TextContent": FakeTextContent, "CallToolResult": FakeCallToolResult}),
        ("uvicorn", {"Config": None, "Server": None}),
    ):
        m = types.ModuleType(mod_name)
        for k, v in attrs.items():
            setattr(m, k, v)
        monkeypatch.setitem(sys.modules, mod_name, m)

    # Record an absent entry too, so the fake-backed import is removed at teardown.
    monkeypatch.setitem(sys.modules, "netrecon_mcp.server", sys.modules.get("netrecon_mcp.server"))
    monkeypatch.delitem(sys.modules, "netrecon_mcp.server", raising=False)
    server_mod = importlib.import_module("netrecon_mcp.server")

    cfg = load_config({"MCP_ALLOWED_CIDRS": f"{TEST_SERVER_IP}/32"})
    srv = server_mod.create_server(cfg)
    listed = asyncio.run(srv.list_tools_handler())
    assert len(listed) == 6
    assert tuple(t.name for t in listed) == TOOL_NAMES
    http_tool = next(t for t in listed if t.name == "http_check")
    assert http_tool.inputSchema == TOOL_INPUT_SCHEMAS["http_check"]
    assert http_tool.outputSchema == HTTP_CHECK_OUTPUT_SCHEMA
    for other in listed:
        if other.name != "http_check":
            assert other.outputSchema == TOOL_OUTPUT_SCHEMA

    # 2. Verify execute_tool("http_check", ...) end-to-end against local ephemeral server.
    resp = b"HTTP/1.1 200 OK\r\nX-Integration: ok\r\nSet-Cookie: tok=secret\r\n\r\nignored body"
    with _LocalTestServer(_send_bytes(resp)) as local_srv:
        real_run = tools_mod.run_http_check

        def patched_run(*args: Any, **kwargs: Any) -> dict[str, Any]:
            kwargs["_port_override"] = local_srv.port
            return real_run(*args, **kwargs)

        monkeypatch.setattr(tools_mod, "run_http_check", patched_run)

        limiter = ConcurrencyLimiter(max_total=2, max_per_tool=1)
        ok_res = asyncio.run(
            execute_tool(
                "http_check",
                {"url": f"http://{TEST_SERVER_IP}/health", "method": "GET"},
                cfg,
                limiter,
            )
        )
        _assert_http_check_envelope_shape(ok_res)
        assert ok_res["ok"] is True
        assert ok_res["data"]["status_code"] == 200
        assert ok_res["data"]["final_url"] == f"http://{TEST_SERVER_IP}/health"
        assert "ignored body" not in json.dumps(ok_res)
        assert "secret" not in json.dumps(ok_res)

        # Denied SSRF through execute_tool
        denied_res = asyncio.run(
            execute_tool(
                "http_check",
                {"url": "http://169.254.169.254/latest/meta-data/", "method": "GET"},
                cfg,
                limiter,
            )
        )
        _assert_http_check_envelope_shape(denied_res)
        assert denied_res["ok"] is False
        assert denied_res["error"]["code"] == "TARGET_DENIED"

        # Invalid input through execute_tool
        invalid_res = asyncio.run(
            execute_tool(
                "http_check",
                {"url": f"http://{TEST_SERVER_IP}/", "method": "POST"},
                cfg,
                limiter,
            )
        )
        _assert_http_check_envelope_shape(invalid_res)
        assert invalid_res["ok"] is False
        assert invalid_res["error"]["code"] == "INVALID_INPUT"

        # BUSY through execute_tool when limiter slot held
        async def run_busy() -> dict[str, Any]:
            async with limiter.acquire("http_check"):
                return await execute_tool(
                    "http_check",
                    {"url": f"http://{TEST_SERVER_IP}/health", "method": "GET"},
                    cfg,
                    limiter,
                )

        busy_res = asyncio.run(run_busy())
        _assert_http_check_envelope_shape(busy_res)
        assert busy_res["ok"] is False
        assert busy_res["error"]["code"] == "BUSY"


def test_nr_k_m6_stalled_connect_cancels_promptly(monkeypatch: pytest.MonkeyPatch) -> None:
    """NR-K-M6 / T-82 / SR-81 / V-64: Cancellation interrupts a pending TCP connect."""
    import errno

    entered = threading.Event()
    cancelled = threading.Event()
    class StalledSocket:
        closed = False
        def setblocking(self, flag: bool) -> None:
            assert not flag
        def connect_ex(self, address: Any) -> int:
            entered.set()
            return errno.EINPROGRESS
        def close(self) -> None:
            self.closed = True
    stalled = StalledSocket()
    monkeypatch.setattr(http_check.socket, "socket", lambda *args: stalled)
    class StalledSelector:
        def __enter__(self) -> Any:
            return self
        def __exit__(self, *args: object) -> None:
            pass
        def register(self, *args: Any) -> None:
            pass
        def select(self, timeout: float) -> list[Any]:
            time.sleep(timeout)
            return []
    monkeypatch.setattr(http_check.selectors, "DefaultSelector", StalledSelector)
    timer = threading.Timer(0.1, cancelled.set)
    timer.start()
    start = time.monotonic()
    try:
        with pytest.raises(http_check.CommandTimeoutError):
            http_check._connect("198.51.100.1", 80, start + 5, cancelled)
        assert entered.is_set()
        assert time.monotonic() - start < 0.7
        assert stalled.closed
    finally:
        timer.cancel()
        timer.join()


def test_redirect_fragment_stripped_and_input_fragment_denied() -> None:
    def router(conn: socket.socket, req: RecordedRequest, _idx: int) -> None:
        if req.target == "/start":
            conn.sendall(f"HTTP/1.1 302 Found\r\nLocation: http://{TEST_SERVER_IP}/next#section\r\n\r\n".encode())
        else:
            conn.sendall(b"HTTP/1.0 200 OK\r\n\r\n")

    with _LocalTestServer(router) as srv:
        result = run_http_check(f"http://{TEST_SERVER_IP}/start", "GET", max_redirects=1,
                                allowed_cidrs=TEST_SERVER_ALLOWED, _port_override=srv.port)
        assert result["ok"] is True
        assert result["data"]["status_code"] == 200
        assert result["data"]["final_url"] == f"http://{TEST_SERVER_IP}/next"
        assert [r.target for r in srv.requests] == ["/start", "/next"]
    denied = run_http_check(f"http://{TEST_SERVER_IP}/start#section", "GET", allowed_cidrs=TEST_SERVER_ALLOWED)
    assert denied["error"]["code"] == "TARGET_DENIED"


def test_tls_details_special_sans_and_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    from cryptography import x509
    from cryptography.x509.oid import NameOID, ObjectIdentifier

    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.com")])
    sans = x509.SubjectAlternativeName([
        x509.OtherName(ObjectIdentifier("1.2.3.4"), b"\x0c\x03abc"),
        x509.DirectoryName(name),
    ])
    cert = types.SimpleNamespace(
        subject=name, issuer=name,
        extensions=types.SimpleNamespace(get_extension_for_class=lambda _cls: types.SimpleNamespace(value=sans)),
        not_valid_before_utc=datetime.now(UTC), not_valid_after_utc=datetime.now(UTC),
    )
    monkeypatch.setattr(x509, "load_der_x509_certificate", lambda _der: cert)
    sock = types.SimpleNamespace(getpeercert=lambda **_kw: b"cert", version=lambda: "TLSv1.3", cipher=lambda: ("cipher",))
    result = http_check._tls_details(sock, "verified_connection", time.monotonic() + 5)
    assert result["sans"] == ["1.2.3.4:0c03616263", "CN=example.com"]
    for der in (b"x" * 65537, b"bad"):
        sock.getpeercert = lambda der=der, **_kw: der
        monkeypatch.setattr(x509, "load_der_x509_certificate", lambda _der: (_ for _ in ()).throw(ValueError()))
        result = http_check._tls_details(sock, "verified_connection", time.monotonic() + 5)
        assert result["details_source"] == "unavailable"
        assert result["verification"] == "verified"
