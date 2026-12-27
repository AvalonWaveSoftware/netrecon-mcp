"""Build k egress gate, pinning, cancellation reaping, and audit JSON tests (T-80, T-82, T-85, SR-79, SR-81, SR-84)."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import os
import re
import signal
import socket
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Self

import pytest

from netrecon_mcp import http_check
from netrecon_mcp.config import load_config
from netrecon_mcp.http_check import run_http_check
from netrecon_mcp.runner import CommandResult, ConcurrencyLimiter, run_command
from netrecon_mcp.sanitize import (
    emit_audit_event,
    format_audit_event,
    get_request_context,
    log_event,
    reset_request_context,
    set_request_context,
)
from netrecon_mcp.targets import (
    PinnedTarget,
    TargetDeniedError,
    check_ip_allowed,
    resolve_and_pin_target,
    validate_cidr_target,
    validate_ip_literal,
    validate_ip_policy,
)
from netrecon_mcp.tools import execute_tool, resolve_dig_server

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

SELF_PROTECTED_IPS = [
    "127.0.0.1",
    "127.255.255.254",
    "::1",
    "169.254.0.1",
    "169.254.169.254",
    "fe80::1",
    "fd00:ec2::254",
    "0.0.0.0",
    "::",
    "::ffff:127.0.0.1",
    "::ffff:169.254.169.254",
    "::ffff:0.0.0.0",
]

DEFAULT_ALLOWED_IPS = [
    "93.184.216.34",
    "10.0.0.1",
    "172.16.0.5",
    "192.168.1.10",
    "fd12:3456::1",
]

UTC_TIMESTAMP_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z\Z")


def _is_pid_alive(pid: int) -> bool:
    """Return True if pid exists and is not in zombie ('Z') state."""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    stat_path = Path(f"/proc/{pid}/stat")
    try:
        stat_text = stat_path.read_text(encoding="ascii", errors="replace")
    except (FileNotFoundError, ProcessLookupError):
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            pass
        pytest.skip(f"/proc/{pid}/stat unreadable while PID {pid} is alive; failing closed")
    except OSError as exc:
        pytest.skip(f"Cannot read /proc/{pid}/stat ({exc}); failing closed")
    parts = stat_text.rsplit(")", 1)
    if len(parts) == 2:
        fields = parts[1].split()
        if fields and fields[0] == "Z":
            return False
    return True


class _RedirectServer:
    """Minimal ephemeral 127.0.0.1 HTTP server returning a fixed redirect response."""

    def __init__(self, location: str) -> None:
        self._payload = f"HTTP/1.1 302 Found\r\nLocation: {location}\r\n\r\n".encode("ascii")
        self._stop = threading.Event()
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self.port = 0
        self.connections = 0

    def __enter__(self) -> Self:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", 0))
        sock.listen(8)
        sock.settimeout(0.05)
        self.port = int(sock.getsockname()[1])
        self._sock = sock
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
        if self._thread is not None:
            self._thread.join(timeout=2.0)

    def _serve(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                conn, _addr = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            self.connections += 1
            try:
                conn.settimeout(2.0)
                raw = bytearray()
                while b"\r\n\r\n" not in raw and len(raw) < 8192:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    raw.extend(chunk)
                conn.sendall(self._payload)
            except OSError:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass


# ---------------------------------------------------------------------------
# 1. Fixed self-protection block (SR-79 / T-80)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("raw_ip", SELF_PROTECTED_IPS)
def test_self_protection_blocks_literal_and_dns_resolved_targets(raw_ip: str) -> None:
    """SR-79 / T-80: Self-protection blocks loopback, link-local, metadata, unspecified, and IPv4-mapped IPv6 before and after DNS."""
    ip = validate_ip_literal(raw_ip)

    # Before DNS (literal)
    with pytest.raises(TargetDeniedError):
        check_ip_allowed(ip)
    with pytest.raises(TargetDeniedError):
        validate_ip_policy(raw_ip)
    with pytest.raises(TargetDeniedError):
        resolve_and_pin_target(raw_ip)

    # After DNS (hostname resolving to protected IP)
    with pytest.raises(TargetDeniedError):
        resolve_and_pin_target("target.example.test", resolver=lambda _h: [raw_ip])

    # End-to-end tool dispatch denies without launching subprocess
    cfg = load_config({})
    limiter = ConcurrencyLimiter()
    runner_called = False

    async def spy_runner(*args: Any, **kwargs: Any) -> CommandResult:
        nonlocal runner_called
        runner_called = True
        return CommandResult(exit_code=0, stdout="", stderr="", truncated=False)

    res_literal = asyncio.run(
        execute_tool("ping", {"target": raw_ip}, cfg, limiter, runner=spy_runner)
    )
    assert runner_called is False
    assert res_literal["ok"] is False
    assert res_literal["error"]["code"] == "TARGET_DENIED"

    res_dns = asyncio.run(
        execute_tool(
            "ping",
            {"target": "target.example.test"},
            cfg,
            limiter,
            runner=spy_runner,
            resolver=lambda _h: [raw_ip],
        )
    )
    assert runner_called is False
    assert res_dns["ok"] is False
    assert res_dns["error"]["code"] == "TARGET_DENIED"


# ---------------------------------------------------------------------------
# 2. Default allow-all (SR-79 / T-80)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("raw_ip", DEFAULT_ALLOWED_IPS)
def test_default_allow_all_permits_public_and_private_ips(raw_ip: str) -> None:
    """SR-79 / T-80: Empty allowed_cidrs allows both public and private IPs outside self-protection."""
    ip = validate_ip_literal(raw_ip)
    check_ip_allowed(ip)
    assert validate_ip_policy(raw_ip) == str(ip)

    pinned_lit = resolve_and_pin_target(raw_ip)
    assert isinstance(pinned_lit, PinnedTarget)
    assert pinned_lit.pinned_ip == str(ip)
    assert pinned_lit.all_ips == (str(ip),)
    assert str(pinned_lit) == str(ip)

    pinned_dns = resolve_and_pin_target("host.internal.test", resolver=lambda _h: [raw_ip])
    assert pinned_dns.original_target == "host.internal.test"
    assert pinned_dns.pinned_ip == str(ip)
    assert pinned_dns.all_ips == (str(ip),)


# ---------------------------------------------------------------------------
# 3. Optional allowed_cidrs restriction & self-protection precedence (SR-79 / T-80)
# ---------------------------------------------------------------------------


def test_optional_allowed_cidrs_restricts_targets_while_self_protection_always_wins() -> None:
    """SR-79 / T-80: allowed_cidrs restricts to configured CIDRs, and self-protection always overrides it."""
    scoped = (ipaddress.ip_network("10.0.0.0/8"),)

    # Allowed inside 10.0.0.0/8 (literal and DNS)
    assert validate_ip_policy("10.0.0.5", allowed_cidrs=scoped) == "10.0.0.5"
    assert validate_ip_policy("10.0.0.5", allowed_cidrs=["10.0.0.0/8"]) == "10.0.0.5"
    pinned = resolve_and_pin_target(
        "app.internal.test",
        allowed_cidrs=scoped,
        resolver=lambda _h: ["10.0.0.5"],
    )
    assert pinned.pinned_ip == "10.0.0.5"

    # Blocked outside 10.0.0.0/8
    for out_of_scope in ("192.168.1.1", "93.184.216.34", "172.16.0.5"):
        with pytest.raises(TargetDeniedError):
            validate_ip_policy(out_of_scope, allowed_cidrs=scoped)
        with pytest.raises(TargetDeniedError):
            resolve_and_pin_target(
                "other.example.test",
                allowed_cidrs=scoped,
                resolver=lambda _h, addr=out_of_scope: [addr],
            )

    # Self-protection still blocks 127.0.0.1 and other protected targets even if explicitly listed in allowed_cidrs
    overbroad = (
        ipaddress.ip_network("127.0.0.0/8"),
        ipaddress.ip_network("169.254.0.0/16"),
        ipaddress.ip_network("0.0.0.0/0"),
        ipaddress.ip_network("::1/128"),
        ipaddress.ip_network("fe80::/10"),
        ipaddress.ip_network("fd00::/8"),
        ipaddress.ip_network("::/0"),
    )
    for protected_ip in SELF_PROTECTED_IPS:
        with pytest.raises(TargetDeniedError):
            check_ip_allowed(validate_ip_literal(protected_ip), allowed_cidrs=overbroad)
        with pytest.raises(TargetDeniedError):
            resolve_and_pin_target(
                "bypass.example.test",
                allowed_cidrs=overbroad,
                resolver=lambda _h, addr=protected_ip: [addr],
            )


# ---------------------------------------------------------------------------
# 4. DNS multi-answer fail-closed & rebinding pinning (SR-79 / SR-81 / T-80)
# ---------------------------------------------------------------------------


def test_dns_multi_answer_with_any_self_protected_ip_rejected_fail_closed() -> None:
    """SR-79 / T-80: Hostname resolving to [10.0.0.1, 127.0.0.1] is rejected fail-closed."""
    for mixed in (
        ["10.0.0.1", "127.0.0.1"],
        ["10.0.0.1", "169.254.169.254"],
        ["93.184.216.34", "::ffff:127.0.0.1"],
    ):
        with pytest.raises(TargetDeniedError):
            resolve_and_pin_target("multi.example.test", resolver=lambda _h, ans=mixed: ans)


@pytest.mark.parametrize("tool_name", ["nmap_scan", "ping", "tracepath"])
def test_dns_rebinding_pinning_passes_pinned_ip_and_dash_n_flag(tool_name: str) -> None:
    """SR-81 / T-80: Hostname resolving to [93.184.216.34] passes pinned IP + -n once to nmap/ping/tracepath."""
    cfg = load_config({})
    limiter = ConcurrencyLimiter()
    resolve_calls = 0
    captured_argv: list[str] = []

    def rebinding_resolver(host: str) -> list[str]:
        nonlocal resolve_calls
        resolve_calls += 1
        assert host == "rebind.example.test"
        return ["93.184.216.34"] if resolve_calls == 1 else ["127.0.0.1"]

    async def capture_runner(argv: list[str], **kwargs: Any) -> CommandResult:
        captured_argv.extend(argv)
        return CommandResult(exit_code=0, stdout="ok\n", stderr="", truncated=False)

    args: dict[str, Any] = {"target": "rebind.example.test"}
    if tool_name == "nmap_scan":
        args["ports"] = [80, 443]

    res = asyncio.run(
        execute_tool(
            tool_name,
            args,
            cfg,
            limiter,
            runner=capture_runner,
            resolver=rebinding_resolver,
        )
    )
    assert res["ok"] is True
    assert resolve_calls == 1
    assert "-n" in captured_argv
    assert "93.184.216.34" in captured_argv
    assert "rebind.example.test" not in captured_argv


# ---------------------------------------------------------------------------
# 5. nmap_scan CIDR overlap enforcement (SR-81 / T-80)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "blocked_cidr",
    [
        "127.0.0.0/24",
        "169.254.169.0/24",
        "0.0.0.0/8",
        "fe80::/64",
        "::1/128",
        "::ffff:127.0.0.0/120",
    ],
)
def test_nmap_scan_rejects_cidrs_overlapping_self_protection(blocked_cidr: str) -> None:
    """SR-81 / T-80: nmap_scan rejects CIDRs overlapping fixed self-protection ranges."""
    with pytest.raises(TargetDeniedError):
        validate_cidr_target(blocked_cidr)

    # Even if explicitly present in allowed_cidrs, self-protection still rejects.
    with pytest.raises(TargetDeniedError):
        validate_cidr_target(
            blocked_cidr,
            allowed_cidrs=(ipaddress.ip_network("0.0.0.0/0"), ipaddress.ip_network("::/0")),
        )

    cfg = load_config({})
    limiter = ConcurrencyLimiter()
    runner_called = False

    async def spy_runner(*args: Any, **kwargs: Any) -> CommandResult:
        nonlocal runner_called
        runner_called = True
        return CommandResult(exit_code=0, stdout="", stderr="", truncated=False)

    res = asyncio.run(
        execute_tool(
            "nmap_scan",
            {"target": blocked_cidr, "ports": [80]},
            cfg,
            limiter,
            runner=spy_runner,
        )
    )
    assert runner_called is False
    assert res["ok"] is False
    assert res["error"]["code"] == "TARGET_DENIED"


def test_nmap_scan_allows_private_cidr_by_default_and_enforces_optional_allowed_cidrs() -> None:
    """SR-81 / T-80: 10.10.0.0/24 allowed by default; out-of-scope CIDR denied when allowed_cidrs is set."""
    assert validate_cidr_target("10.10.0.0/24") == "10.10.0.0/24"

    cfg = load_config({})
    limiter = ConcurrencyLimiter()
    captured_argv: list[str] = []

    async def capture_runner(argv: list[str], **kwargs: Any) -> CommandResult:
        captured_argv.extend(argv)
        return CommandResult(exit_code=0, stdout="Nmap done\n", stderr="", truncated=False)

    res = asyncio.run(
        execute_tool(
            "nmap_scan",
            {"target": "10.10.0.0/24", "ports": [443]},
            cfg,
            limiter,
            runner=capture_runner,
        )
    )
    assert res["ok"] is True
    assert "-n" in captured_argv
    assert captured_argv[-1] == "10.10.0.0/24"

    # Scoped allowed_cidrs permits subnet inside scope and denies outside scope
    cfg_scoped = load_config({"MCP_ALLOWED_CIDRS": "10.10.0.0/16"})
    assert validate_cidr_target("10.10.0.0/24", cfg_scoped.allowed_cidrs) == "10.10.0.0/24"
    with pytest.raises(TargetDeniedError):
        validate_cidr_target("10.20.0.0/24", cfg_scoped.allowed_cidrs)


# ---------------------------------------------------------------------------
# 6. dig_lookup egress gate (SR-81 / T-82)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_resolver",
    [
        "127.0.0.1",
        "127.0.0.53",
        "@127.0.0.1",
        "::1",
        "169.254.169.254",
        "::ffff:127.0.0.1",
    ],
)
def test_dig_lookup_rejects_explicit_loopback_and_metadata_resolvers(bad_resolver: str) -> None:
    """SR-81 / T-82: Explicit loopback or metadata resolver is rejected before running dig."""
    with pytest.raises(TargetDeniedError):
        resolve_dig_server(server=bad_resolver)

    cfg = load_config({})
    limiter = ConcurrencyLimiter()
    runner_called = False

    async def spy_runner(*args: Any, **kwargs: Any) -> CommandResult:
        nonlocal runner_called
        runner_called = True
        return CommandResult(exit_code=0, stdout="", stderr="", truncated=False)

    res = asyncio.run(
        execute_tool(
            "dig_lookup",
            {"name": "example.com", "type": "A"},
            cfg,
            limiter,
            runner=spy_runner,
            dig_server=bad_resolver,
        )
    )
    assert runner_called is False
    assert res["ok"] is False
    assert res["error"]["code"] == "TARGET_DENIED"


def test_dig_lookup_rejects_resolv_conf_with_loopback_stub_fail_closed(tmp_path: Path) -> None:
    """SR-81 / T-82: resolv.conf containing only loopback stub (127.0.0.53), mixed loopback, empty, or symlink fails closed."""
    stub_only = tmp_path / "resolv_stub.conf"
    stub_only.write_text("# systemd-resolved stub\nnameserver 127.0.0.53\n", encoding="ascii")

    mixed_conf = tmp_path / "resolv_mixed.conf"
    mixed_conf.write_text("nameserver 1.1.1.1\nnameserver 127.0.0.53\n", encoding="ascii")

    empty_conf = tmp_path / "resolv_empty.conf"
    empty_conf.write_text("# no nameservers\nsearch example.com\n", encoding="ascii")

    valid_target = tmp_path / "resolv_real.conf"
    valid_target.write_text("nameserver 1.1.1.1\n", encoding="ascii")
    symlink_conf = tmp_path / "resolv_link.conf"
    symlink_conf.symlink_to(valid_target)

    cfg = load_config({})
    limiter = ConcurrencyLimiter()
    runner_called = False

    async def spy_runner(*args: Any, **kwargs: Any) -> CommandResult:
        nonlocal runner_called
        runner_called = True
        return CommandResult(exit_code=0, stdout="", stderr="", truncated=False)

    for conf_path in (stub_only, mixed_conf, empty_conf, symlink_conf):
        with pytest.raises(TargetDeniedError):
            resolve_dig_server(server=None, resolv_conf_path=str(conf_path))

        res = asyncio.run(
            execute_tool(
                "dig_lookup",
                {"name": "example.com", "type": "A"},
                cfg,
                limiter,
                runner=spy_runner,
                resolv_conf_path=str(conf_path),
            )
        )
        assert runner_called is False
        assert res["ok"] is False
        assert res["error"]["code"] == "TARGET_DENIED"


def test_dig_lookup_pins_valid_resolver_as_at_ip(tmp_path: Path) -> None:
    """SR-81 / T-82: Valid resolver (from resolv.conf or hostname) is pinned as @<ip> in dig argv."""
    valid_conf = tmp_path / "resolv_valid.conf"
    valid_conf.write_text("nameserver 1.1.1.1 # cloudflare\nnameserver 9.9.9.9\n", encoding="ascii")

    cfg = load_config({})
    limiter = ConcurrencyLimiter()
    captured_argvs: list[list[str]] = []

    async def capture_runner(argv: list[str], **kwargs: Any) -> CommandResult:
        captured_argvs.append(list(argv))
        return CommandResult(exit_code=0, stdout="example.com. 60 IN A 93.184.216.34\n", stderr="", truncated=False)

    # 1. From valid resolv.conf
    res_conf = asyncio.run(
        execute_tool(
            "dig_lookup",
            {"name": "example.com", "type": "A"},
            cfg,
            limiter,
            runner=capture_runner,
            resolv_conf_path=str(valid_conf),
        )
    )
    assert res_conf["ok"] is True
    assert "@1.1.1.1" in captured_argvs[0]

    # 2. From explicit hostname resolver pinned to numeric IP
    res_host = asyncio.run(
        execute_tool(
            "dig_lookup",
            {"name": "example.com", "type": "A"},
            cfg,
            limiter,
            runner=capture_runner,
            dig_server="@dns.example.test",
            resolver=lambda h: ["9.9.9.9"] if h == "dns.example.test" else [],
        )
    )
    assert res_host["ok"] is True
    assert "@9.9.9.9" in captured_argvs[1]
    assert "@dns.example.test" not in captured_argvs[1]


# ---------------------------------------------------------------------------
# 7. whois_lookup egress gate & referral chasing (SR-81 / T-82)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("referral_line", "extra_dns"),
    [
        ("Registrar WHOIS Server: 127.0.0.1\n", {}),
        ("refer: 169.254.169.254\n", {}),
        ("whois: ::ffff:127.0.0.1\n", {}),
        ("Registrar WHOIS Server: [::ffff:127.0.0.1]:43\n", {}),
        (
            "Registrar WHOIS Server: evil-ref.example.test\n",
            {"evil-ref.example.test": ["127.0.0.1"]},
        ),
        (
            "ReferralServer: whois://evil-meta.example.test:43\n",
            {"evil-meta.example.test": ["169.254.169.254"]},
        ),
        ("ReferralServer: rwhois://whois.registrar.example:4321\n", {}),
        ("Registrar WHOIS Server: whois.registrar.example:8080\n", {}),
    ],
)
def test_whois_lookup_pins_initial_server_and_blocks_unsafe_referrals(
    referral_line: str,
    extra_dns: dict[str, list[str]],
) -> None:
    """SR-81 / T-82: Initial WHOIS server pinned via -h <ip>; loopback/metadata/unsafe referrals blocked."""
    cfg = load_config({})
    limiter = ConcurrencyLimiter()
    captured_argvs: list[list[str]] = []

    def fake_resolver(host: str) -> list[str]:
        if host in extra_dns:
            return extra_dns[host]
        if host == "whois.verisign-grs.com":
            return ["192.0.32.59"]
        return ["198.51.100.43"]

    async def capture_runner(argv: list[str], **kwargs: Any) -> CommandResult:
        captured_argvs.append(list(argv))
        return CommandResult(
            exit_code=0,
            stdout=f"Domain Name: EXAMPLE.COM\n{referral_line}",
            stderr="",
            truncated=False,
        )

    res = asyncio.run(
        execute_tool(
            "whois_lookup",
            {"domain": "example.com"},
            cfg,
            limiter,
            runner=capture_runner,
            resolver=fake_resolver,
        )
    )
    assert res["ok"] is False
    assert res["error"]["code"] == "TARGET_DENIED"
    # Hop 1 ran with pinned initial IP; blocked referral never launched hop 2
    assert len(captured_argvs) == 1
    assert "-h" in captured_argvs[0]
    h_idx = captured_argvs[0].index("-h")
    assert captured_argvs[0][h_idx + 1] == "192.0.32.59"
    assert "whois.verisign-grs.com" not in captured_argvs[0]


def test_whois_lookup_follows_safe_referral_and_enforces_hop_cap() -> None:
    """SR-81 / T-82: Safe WHOIS referral is pinned via -h <ip> and bounded by hop cap."""
    cfg = load_config({})
    limiter = ConcurrencyLimiter()
    captured_argvs: list[list[str]] = []

    dns_map = {
        "whois.verisign-grs.com": ["192.0.32.59"],
        "whois.registrar.example": ["93.184.216.43"],
        "whois.third-hop.example": ["9.9.9.43"],
    }

    async def capture_runner(argv: list[str], **kwargs: Any) -> CommandResult:
        captured_argvs.append(list(argv))
        if len(captured_argvs) == 1:
            return CommandResult(
                exit_code=0,
                stdout="Domain Name: EXAMPLE.COM\nRegistrar WHOIS Server: whois.registrar.example\n",
                stderr="",
                truncated=False,
            )
        return CommandResult(
            exit_code=0,
            stdout=(
                "Domain Name: EXAMPLE.COM\n"
                "Registrar: Safe Registrar\n"
                "Registrar WHOIS Server: whois.third-hop.example\n"
            ),
            stderr="",
            truncated=False,
        )

    res = asyncio.run(
        execute_tool(
            "whois_lookup",
            {"domain": "example.com"},
            cfg,
            limiter,
            runner=capture_runner,
            resolver=lambda host: dns_map[host],
        )
    )
    assert res["ok"] is True
    assert "Safe Registrar" in res["stdout"]
    # Exactly 2 hops executed; hop 3 is never chased due to _WHOIS_MAX_HOPS == 2
    assert len(captured_argvs) == 2
    assert captured_argvs[0][captured_argvs[0].index("-h") + 1] == "192.0.32.59"
    assert captured_argvs[1][captured_argvs[1].index("-h") + 1] == "93.184.216.43"
    assert "whois.verisign-grs.com" not in captured_argvs[0]
    assert "whois.registrar.example" not in captured_argvs[1]


# ---------------------------------------------------------------------------
# 8. http_check redirect egress gate (SR-81 / T-82)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "redirect_location",
    [
        "http://169.254.169.254/latest/meta-data/",
        "http://[::ffff:127.0.0.1]/",
        "http://127.0.0.1/secret",
        "http://loopback-alias.example.test/",
    ],
)
def test_http_check_redirect_egress_gate_blocks_self_protected_targets(
    monkeypatch: pytest.MonkeyPatch,
    redirect_location: str,
) -> None:
    """SR-81 / T-82: Redirect to metadata, IPv4-mapped loopback, loopback literal, or loopback DNS is BLOCKED."""
    test_ip = "198.51.100.10"
    orig_connect = http_check._connect

    with _RedirectServer(redirect_location) as srv:

        def routed_connect(ip: str, port: int, deadline: float, cancel_event: Any = None) -> socket.socket:
            if ip == test_ip and port == srv.port:
                return orig_connect("127.0.0.1", port, deadline, cancel_event)
            raise AssertionError(f"Unexpected connection attempt to {ip}:{port}")

        monkeypatch.setattr(http_check, "_connect", routed_connect)

        def resolver(host: str) -> list[str]:
            if host == "loopback-alias.example.test":
                return ["127.0.0.1"]
            return [test_ip]

        for allowed in (
            (),
            (ipaddress.ip_network("0.0.0.0/0"), ipaddress.ip_network("::/0")),
        ):
            res = run_http_check(
                "http://entry.example.test/start",
                "GET",
                max_redirects=2,
                allowed_cidrs=allowed,
                resolver=resolver,
                _port_override=srv.port,
            )
            assert res["ok"] is False
            assert res["error"] is not None
            assert res["error"]["code"] == "TARGET_DENIED"

        # Exactly 2 initial requests (one per allowed_cidrs case), zero redirect connections
        assert srv.connections == 2


# ---------------------------------------------------------------------------
# 9. runner.py cancellation & process-group cleanup (SR-81 / T-82)
# ---------------------------------------------------------------------------


def test_run_command_cancellation_reaps_process_group_and_grandchild(tmp_path: Path) -> None:
    """SR-81 / T-82: Cancelling run_command terminates child and SIGTERM-ignoring grandchild process group."""
    pid_file = tmp_path / "cancel_pids.txt"
    grandchild_code = (
        "import signal, time; "
        "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
        "time.sleep(60)"
    )
    pid_tmp = tmp_path / "cancel_pids.tmp"
    child_script = (
        "import os, pathlib, subprocess, sys, time\n"
        f"gc = subprocess.Popen([sys.executable, '-c', {grandchild_code!r}])\n"
        f"tmp = pathlib.Path({str(pid_tmp)!r})\n"
        "tmp.write_text(f'{os.getpid()},{gc.pid}', encoding='ascii')\n"
        f"tmp.replace({str(pid_file)!r})\n"
        "time.sleep(60)\n"
    )

    async def exercise() -> None:
        task = asyncio.create_task(
            run_command(
                [sys.executable, "-c", child_script],
                timeout_s=30.0,
                max_stdout_bytes=4096,
                max_stderr_bytes=4096,
            )
        )
        wait_deadline = time.monotonic() + 5.0
        while not pid_file.exists() and time.monotonic() < wait_deadline:
            await asyncio.sleep(0.05)
        assert pid_file.exists(), "Child did not write PID file before cancellation"

        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    started = time.monotonic()
    asyncio.run(exercise())
    assert (time.monotonic() - started) < 5.0

    child_pid, grandchild_pid = (
        int(tok) for tok in pid_file.read_text(encoding="ascii").strip().split(",")
    )
    try:
        reap_deadline = time.monotonic() + 2.0
        while (
            _is_pid_alive(child_pid) or _is_pid_alive(grandchild_pid)
        ) and time.monotonic() < reap_deadline:
            time.sleep(0.05)
        assert not _is_pid_alive(child_pid), f"Child PID {child_pid} survived cancellation"
        assert not _is_pid_alive(grandchild_pid), (
            f"Grandchild PID {grandchild_pid} survived process-group cancellation cleanup"
        )
    finally:
        for pid in (child_pid, grandchild_pid):
            if _is_pid_alive(pid):
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass


def test_execute_tool_cancellation_emits_audit_event_and_releases_limiter(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """SR-81 / SR-84: Cancelling execute_tool emits CANCELLED audit event and frees concurrency slot."""
    cfg = load_config({})
    limiter = ConcurrencyLimiter(max_total=1, max_per_tool=1)
    entered = asyncio.Event()

    async def blocking_runner(*args: Any, **kwargs: Any) -> CommandResult:
        entered.set()
        await asyncio.sleep(30.0)
        return CommandResult(exit_code=0, stdout="", stderr="", truncated=False)

    async def exercise() -> None:
        task = asyncio.create_task(
            execute_tool("ping", {"target": "93.184.216.34"}, cfg, limiter, runner=blocking_runner)
        )
        await asyncio.wait_for(entered.wait(), timeout=2.0)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

        # Limiter slot must have been released on cancellation
        async with limiter.acquire("ping"):
            pass

    asyncio.run(exercise())
    captured = capsys.readouterr()
    assert captured.out == ""
    lines = [ln for ln in captured.err.splitlines() if ln.strip()]
    assert len(lines) == 1
    ev = json.loads(lines[0])
    assert ev["event"] == "tool_error"
    assert ev["decision"] == "error"
    assert ev["error_code"] == "CANCELLED"
    assert ev["tool"] == "ping"


# ---------------------------------------------------------------------------
# 10. sanitize.py structured audit JSON tests (SR-84 / T-85)
# ---------------------------------------------------------------------------


def test_audit_event_single_line_json_and_utc_timestamp() -> None:
    """SR-84 / T-85: Audit event is single-line JSON with UTC timestamp and bounded duration."""
    before = datetime.now(UTC)
    line = format_audit_event(
        tool="ping",
        target="93.184.216.34",
        resolved_ip="93.184.216.34",
        decision="allow",
        duration_ms=12.3456,
        extra_error_code=None,
    )
    after = datetime.now(UTC)

    assert "\n" not in line
    assert "\r" not in line
    record = json.loads(line)
    assert record["event"] == "tool_executed"
    assert record["decision"] == "allow"
    assert record["tool"] == "ping"
    assert record["target"] == "93.184.216.34"
    assert record["resolved_ip"] == "93.184.216.34"
    assert record["duration_ms"] == 12.346
    assert record["error_code"] is None

    ts_raw = record["timestamp"]
    assert UTC_TIMESTAMP_RE.fullmatch(ts_raw) is not None
    ts = datetime.strptime(ts_raw, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=UTC)
    assert before <= ts <= after

    # Non-finite or negative durations clamp safely to 0.0 and unknown decisions clamp to error
    bad_line = format_audit_event(
        tool="ping",
        target="93.184.216.34",
        resolved_ip=None,
        decision="bogus_decision",
        duration_ms=float("nan"),
        extra_error_code="INTERNAL_ERROR",
    )
    bad_record = json.loads(bad_line)
    assert bad_record["decision"] == "error"
    assert bad_record["event"] == "tool_error"
    assert bad_record["duration_ms"] == 0.0


def test_audit_event_verified_oauth_claims_vs_null_for_static_bearer() -> None:
    """SR-84 / T-85: OAuth request context populates identity claims; static bearer forces all claims to null."""
    principal = {
        "iss": "https://login.example.test/tenant",
        "sub": "subject-42",
        "oid": "object-99",
        "tid": "tenant-77",
        "client_id": "mcp-client-1",
    }

    oauth_token = set_request_context(
        request_id="req-oauth-1",
        auth_mode="oauth",
        client_ip="203.0.113.5",
        principal=principal,
    )
    try:
        ctx = get_request_context()
        assert ctx is not None and ctx["sub"] == "subject-42"
        oauth_rec = json.loads(
            format_audit_event("nmap_scan", "10.0.0.5", "10.0.0.5", "allow", 45.2)
        )
        assert oauth_rec["request_id"] == "req-oauth-1"
        assert oauth_rec["auth_mode"] == "oauth"
        assert oauth_rec["client_ip"] == "203.0.113.5"
        assert oauth_rec["iss"] == principal["iss"]
        assert oauth_rec["sub"] == principal["sub"]
        assert oauth_rec["oid"] == principal["oid"]
        assert oauth_rec["tid"] == principal["tid"]
        assert oauth_rec["client_id"] == principal["client_id"]
    finally:
        reset_request_context(oauth_token)

    assert get_request_context() is None

    for static_mode in ("bearer", "static_bearer", "static-bearer"):
        bearer_token = set_request_context(
            request_id="req-bearer-1",
            auth_mode=static_mode,
            client_ip="203.0.113.6",
            principal=principal,
        )
        try:
            bearer_rec = json.loads(
                format_audit_event("ping", "10.0.0.1", "10.0.0.1", "allow", 5.0)
            )
            assert bearer_rec["request_id"] == "req-bearer-1"
            assert bearer_rec["auth_mode"] == static_mode
            assert bearer_rec["client_ip"] == "203.0.113.6"
            for claim in ("iss", "sub", "oid", "tid", "client_id"):
                assert bearer_rec[claim] is None
        finally:
            reset_request_context(bearer_token)


def test_audit_event_escapes_control_chars_and_newline_log_injection(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """SR-84 / T-85: Control characters, terminal escapes, bidi overrides, and newline injection are neutralized."""
    injected_target = 'evil.test"\n{"event":"forged","decision":"allow"}\r\x1b[31mRED\x1b]0;pwn\x07\x00\u202e'
    tok = set_request_context(
        request_id="req-\r\ninjected",
        auth_mode="oauth",
        client_ip="203.0.113.9\n127.0.0.1",
        principal={"sub": "user\x1b[31m\nforged", "iss": "https://iss.example\r\n"},
    )
    try:
        emit_audit_event(
            tool="ping",
            target=injected_target,
            resolved_ip="93.184.216.34",
            decision="deny",
            duration_ms=1.5,
            extra_error_code="TARGET_DENIED\nFAKE",
        )
    finally:
        reset_request_context(tok)

    captured = capsys.readouterr()
    assert captured.out == ""
    lines = [ln for ln in captured.err.splitlines() if ln.strip()]
    assert len(lines) == 1
    raw_line = lines[0]
    assert "\x1b" not in raw_line
    assert "\x00" not in raw_line
    assert "\u202e" not in raw_line
    rec = json.loads(raw_line)
    assert rec["event"] == "tool_denied"
    assert rec["decision"] == "deny"
    assert "\n" not in rec["target"]
    assert "\r" not in rec["target"]
    assert "\n" not in rec["request_id"]
    assert "\n" not in rec["sub"]


def test_audit_event_zero_bearer_and_jwt_token_leakage(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """SR-84 / T-85: Bearer tokens, Authorization headers, and JWT fragments never appear in audit logs."""
    synthetic_bearer_val = "synthetic-tok-" + ("a" * 32)
    synthetic_basic_val = "synthetic-basic-" + ("b" * 24)
    synthetic_jwt_hdr = "eyJ" + "hbGciOiJSUzI1NiJ9"
    synthetic_jwt_pay = "eyJ" + "zdWIiOiJ0ZXN0LXVzZXIifQ"
    synthetic_jwt_sig = "sigpart_" + ("c" * 24)
    synthetic_jwt = f"{synthetic_jwt_hdr}.{synthetic_jwt_pay}.{synthetic_jwt_sig}"

    tok = set_request_context(
        request_id=f"req Bearer {synthetic_bearer_val}",
        auth_mode="oauth",
        client_ip="203.0.113.11",
        principal={
            "iss": f"Authorization: Bearer {synthetic_bearer_val}",
            "sub": f"jwt={synthetic_jwt}",
            "client_id": f"Basic {synthetic_basic_val}",
        },
    )
    try:
        emit_audit_event(
            tool="http_check",
            target=f"https://example.test/?t=Bearer {synthetic_bearer_val}&j={synthetic_jwt}",
            resolved_ip="93.184.216.34",
            decision="allow",
            duration_ms=8.0,
            extra_error_code=None,
        )
    finally:
        reset_request_context(tok)

    log_event(
        "auth_check",
        token=synthetic_bearer_val,
        authorization=f"Bearer {synthetic_bearer_val}",
        detail=f"saw {synthetic_jwt}",
    )

    captured = capsys.readouterr()
    assert captured.out == ""
    combined_err = captured.err
    for secret_fragment in (
        synthetic_bearer_val,
        synthetic_basic_val,
        synthetic_jwt_hdr,
        synthetic_jwt_pay,
        synthetic_jwt_sig,
    ):
        assert secret_fragment not in combined_err

    lines = [ln for ln in combined_err.splitlines() if ln.strip()]
    assert len(lines) == 2
    audit_rec = json.loads(lines[0])
    assert "[redacted]" in audit_rec["request_id"]
    assert "[redacted]" in audit_rec["iss"]
    assert "[redacted]" in audit_rec["sub"]
    assert "[redacted]" in audit_rec["client_id"]
    assert "[redacted]" in audit_rec["target"]
    log_rec = json.loads(lines[1])
    assert "token" not in log_rec
    assert "authorization" not in log_rec
    assert "[redacted]" in log_rec["detail"]


def test_nr_k_m4_http_audit_redacts_url_and_attributes_denied_hop(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    """NR-K-M4 / SR-84 / T-85 / V-AUDIT: Audit only validated origins on every hop."""
    from netrecon_mcp import tools
    from netrecon_mcp.sanitize import sanitize_url_for_audit

    assert sanitize_url_for_audit("https://user:pass@[2001:db8::1]:443/a?api_key=secret#frag") == (
        "https://[2001:db8::1]:443"
    )
    assert sanitize_url_for_audit("https://user:pass@[broken?secret") == ""
    for invalid in ("https://example.test\\bad/path", "https://example.test:",
                    "https://example.test:0", "https://example.test:65536",
                    "https://bad_host.test/path", "https://[v1.test]/path",
                    "https://example.test/a\nsecret", "https://example.test/a b"):
        assert sanitize_url_for_audit(invalid) == ""
    class RedirectSocket:
        def __init__(self) -> None:
            self.data = bytearray(
                b"HTTP/1.1 302 Found\r\n"
                b"Location: http://blocked.example.test/reset/redirect-opaque?api_key=secret\r\n\r\n"
            )
        def __enter__(self) -> Self:
            return self
        def __exit__(self, *args: object) -> None:
            self.close()
        def settimeout(self, timeout: float) -> None:
            pass
        def sendall(self, data: bytes) -> None:
            pass
        def recv(self, size: int) -> bytes:
            data = bytes(self.data[:size])
            del self.data[:size]
            return data
        def close(self) -> None:
            pass

    def connect(ip: str, port: int, deadline: float, cancel_event: Any = None) -> RedirectSocket:
        assert ip == "198.51.100.10"
        return RedirectSocket()

    monkeypatch.setattr(http_check, "_connect", connect)
    for denied_ip, config in (
        ("127.0.0.1", load_config({})),
        ("203.0.113.5", load_config({"MCP_ALLOWED_CIDRS": "198.51.100.0/24"})),
    ):
        result = asyncio.run(execute_tool(
            "http_check", {"url": "http://entry.example.test/reset/initial-opaque?token=secret",
                           "method": "GET", "max_redirects": 1},
            config, ConcurrencyLimiter(),
            resolver=lambda host, denied_ip=denied_ip: [denied_ip] if host == "blocked.example.test"
            else ["198.51.100.10"],
        ))
        assert result["error"]["code"] == "TARGET_DENIED"
        event = json.loads(capsys.readouterr().err)
        assert event["target"] == "http://blocked.example.test"
        assert event["resolved_ip"] == denied_ip
        assert all(value not in json.dumps(event) for value in ("secret", "initial-opaque", "redirect-opaque"))
    result = asyncio.run(execute_tool(
        "http_check", {"url": "http://entry.example.test/reset/initial-opaque", "method": "GET"},
        load_config({}), ConcurrencyLimiter(), resolver=lambda _: ["127.0.0.1"],
    ))
    assert result["error"]["code"] == "TARGET_DENIED"
    event = json.loads(capsys.readouterr().err)
    assert event["target"] == "http://entry.example.test"
    assert "initial-opaque" not in json.dumps(event)
    assert tools._extract_audit_target("http_check", {"url": "https://u:p@example.test/x?q=s#f"}) == "https://example.test"


def test_nr_k_m5_teredo_cidr_is_denied() -> None:
    """NR-K-M5 / SR-79 / T-80 / V-06: Teredo networks overlap fixed self-protection."""
    for network in ("2001:0000:4136:e378:8000:63bf:80ff:fffe/128", "2001::/32"):
        with pytest.raises(TargetDeniedError):
            validate_cidr_target(network)


def test_nr_k_m6_dns_saturation_and_http_cancellation() -> None:
    """NR-K-M6 / SR-81 / T-82 / V-64: DNS saturation is fail-fast and cancellation prompt."""
    from netrecon_mcp import tools
    from netrecon_mcp.runner import BusyError

    release = threading.Event()
    started = threading.Barrier(9)
    def blocked(_host: str) -> list[str]:
        started.wait(timeout=5)
        release.wait(timeout=10)
        return ["198.51.100.10"]

    async def exercise() -> None:
        tasks = [asyncio.create_task(tools._resolve_with_timeout(
            f"host{i}.example.test", (), blocked, 10)) for i in range(8)]
        try:
            await asyncio.to_thread(started.wait, 5)
            before = time.monotonic()
            with pytest.raises(BusyError):
                await tools._resolve_with_timeout("extra.example.test", (), blocked, 10)
            assert time.monotonic() - before < 0.5
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            with pytest.raises(BusyError):
                await tools._resolve_with_timeout("extra.example.test", (), blocked, 10)
        finally:
            release.set()

    asyncio.run(exercise())
    entered = threading.Event()
    release_http = threading.Event()
    def slow(_host: str) -> list[str]:
        entered.set()
        release_http.wait(10)
        return ["198.51.100.10"]

    async def cancel_http() -> None:
        limiter = ConcurrencyLimiter(max_total=1, max_per_tool=1)
        task = asyncio.create_task(execute_tool(
            "http_check", {"url": "http://slow.example.test/", "method": "GET"},
            load_config({}), limiter, resolver=slow))
        try:
            assert await asyncio.to_thread(entered.wait, 3)
            before = time.monotonic()
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            assert time.monotonic() - before < 1.0
            async with limiter.acquire("http_check"):
                pass
        finally:
            release_http.set()
    asyncio.run(cancel_http())


def test_nr_k_m6_http_dns_slots_recover_after_workers_complete(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """NR-K-M6 / SR-81 / T-82 / V-64: HTTP DNS slots remain held until workers finish."""
    from netrecon_mcp.runner import BusyError, CommandTimeoutError

    release = threading.Event()
    started = threading.Barrier(5)
    cancel = threading.Event()

    def blocked(_host: str) -> list[str]:
        started.wait(timeout=5)
        release.wait(timeout=10)
        return ["198.51.100.10"]

    with ThreadPoolExecutor(max_workers=4) as dns, ThreadPoolExecutor(max_workers=4) as callers:
        monkeypatch.setattr(http_check, "_DNS", dns)
        monkeypatch.setattr(http_check, "_DNS_SLOTS", threading.BoundedSemaphore(4))
        futures = [callers.submit(http_check._resolve, f"host{i}.example.test", (), blocked,
                                  time.monotonic() + 10, cancel) for i in range(4)]
        try:
            started.wait(timeout=5)
            with pytest.raises(BusyError):
                http_check._resolve("extra.example.test", (), blocked, time.monotonic() + 2)
            cancel.set()
            for future in futures:
                with pytest.raises(CommandTimeoutError):
                    future.result(timeout=3)
            with pytest.raises(BusyError):
                http_check._resolve("extra.example.test", (), blocked, time.monotonic() + 2)
        finally:
            release.set()
        deadline = time.monotonic() + 5
        while True:
            try:
                assert http_check._resolve("recovered.example.test", (), lambda _: ["198.51.100.10"],
                                           time.monotonic() + 2) == "198.51.100.10"
                break
            except BusyError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.01)


def test_qa_k_m6_allowed_cidrs_do_not_restrict_dns_or_whois_servers(tmp_path: Path) -> None:
    """QA-K-M6 / SR-81 / T-82 / V-EGRESS: Resolver and WHOIS hops use fixed blocks only."""
    cfg = load_config({"MCP_ALLOWED_CIDRS": "10.10.0.0/16"})
    conf = tmp_path / "resolv.conf"
    conf.write_text("nameserver 1.1.1.1\n", encoding="ascii")
    calls: list[list[str]] = []
    async def runner(argv: list[str], **kwargs: Any) -> CommandResult:
        calls.append(argv)
        referral = "refer: referral.example.test\n" if argv[0].endswith("whois") and sum(
            item[0].endswith("whois") for item in calls) == 1 else ""
        return CommandResult(exit_code=0, stdout=referral, stderr="", truncated=False)
    async def exercise() -> None:
        limiter = ConcurrencyLimiter()
        result = await execute_tool("dig_lookup", {"name": "example.com", "type": "A"},
                                    cfg, limiter, runner=runner, resolv_conf_path=str(conf))
        assert result["ok"]
        for args, extra in (({"name": "example.com", "type": "A"}, {"dig_server": "dns.example.test"}),
                            ({"name": "example.com", "type": "A", "server": "9.9.9.9"}, {})):
            result = await execute_tool("dig_lookup", args, cfg, limiter, runner=runner,
                                        resolver=lambda _: ["9.9.9.9"], **extra)
            assert result["error"]["code"] == "TARGET_DENIED"
        result = await execute_tool("whois_lookup", {"domain": "example.com"}, cfg, limiter,
                                    runner=runner, resolver=lambda _: ["9.9.9.9"])
        assert result["ok"]
        result = await execute_tool("ping", {"target": "192.0.2.1"}, cfg, limiter, runner=runner)
        assert result["error"]["code"] == "TARGET_DENIED"
    asyncio.run(exercise())
    assert len(calls) == 3
    assert "@1.1.1.1" in calls[0]
    assert all("-h" in argv and "9.9.9.9" in argv for argv in calls[1:])


def test_nr_k_l2_whois_explicit_no_recursion() -> None:
    """NR-K-L2 / SR-81 / T-82 / V-EGRESS: WHOIS pins its server and disables recursion."""
    from netrecon_mcp.tools import build_whois_argv
    argv = build_whois_argv("example.com", "192.0.2.43")
    assert "--no-recursion" in argv
    assert argv[argv.index("-h") + 1] == "192.0.2.43"


def test_nr_k_l7_resolution_and_denial_are_indistinguishable(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    """NR-K-L7 / SR-79 / T-80 / V-06: DNS absence and policy denial share client error."""
    cfg = load_config({})
    from netrecon_mcp import tools
    from netrecon_mcp.targets import TargetResolutionError, TargetValidationError

    async def exercise() -> None:
        limiter = ConcurrencyLimiter()
        for tool, args in (("ping", {"target": "example.test"}),
                           ("http_check", {"url": "http://example.test/", "method": "GET"})):
            errors = []
            for answer in ([], ["127.0.0.1"]):
                result = await execute_tool(tool, args, cfg, limiter, resolver=lambda _, answer=answer: answer)
                errors.append(result["error"])
            assert errors == [{"code": "TARGET_DENIED", "message":
                               "Target is not permitted or could not be resolved"}] * 2
            events = [json.loads(line) for line in capsys.readouterr().err.splitlines()]
            assert [(event["decision"], event["event"]) for event in events] == [
                ("error", "tool_error"), ("deny", "tool_denied")]
        for tool, args, module, attr in (
            ("ping", {"target": "example.test"}, tools, "_resolve_with_timeout"),
            ("http_check", {"url": "http://example.test/", "method": "GET"}, http_check, "_resolve"),
        ):
            errors = []
            for exception in (TargetResolutionError, TargetValidationError):
                def fail(*args: Any, error_type: type[Exception] = exception, **kwargs: Any) -> Any:
                    raise error_type("private detail")
                async def async_fail(*args: Any, **kwargs: Any) -> Any:
                    return fail(*args, **kwargs)
                with monkeypatch.context() as patch:
                    patch.setattr(module, attr, async_fail if tool == "ping" else fail)
                    result = await execute_tool(tool, args, cfg, limiter)
                errors.append(result["error"])
            assert errors == [{"code": "TARGET_DENIED", "message":
                               "Target is not permitted or could not be resolved"}] * 2
            events = [json.loads(line) for line in capsys.readouterr().err.splitlines()]
            assert [(event["decision"], event["event"]) for event in events] == [
                ("error", "tool_error"), ("deny", "tool_denied")]
    asyncio.run(exercise())
