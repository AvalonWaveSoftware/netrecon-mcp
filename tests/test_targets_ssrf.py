"""Target validation, SSRF policy, and resolve-once IP pinning tests (V-06, V-07)."""

from __future__ import annotations

import asyncio
import ipaddress
from typing import Any

import pytest

from netrecon_mcp.config import load_config
from netrecon_mcp.runner import CommandResult, ConcurrencyLimiter
from netrecon_mcp.schemas import TOOL_INPUT_SCHEMAS
from netrecon_mcp.targets import (
    TargetDeniedError,
    TargetResolutionError,
    TargetValidationError,
    check_ip_allowed,
    resolve_and_pin_target,
    validate_hostname,
    validate_ip_literal,
)
from netrecon_mcp.tools import execute_tool

BLOCKED_DEFAULT_IPS = [
    # Loopback
    "127.0.0.1",
    "127.255.255.254",
    "::1",
    # Cloud metadata & IPv4 link-local
    "169.254.169.254",
    "169.254.0.1",
    # IPv6 link-local
    "fe80::1",
    # Unspecified
    "0.0.0.0",
    "::",
    # Multicast
    "224.0.0.1",
    "239.255.255.250",
    "ff02::1",
    # Broadcast
    "255.255.255.255",
    # IPv4-mapped IPv6 embedding self-protected ranges
    "::ffff:127.0.0.1",
    "::ffff:169.254.169.254",
    "::ffff:0.0.0.0",
    "::ffff:255.255.255.255",
    # 6to4 embedding 127.0.0.1 and 169.254.169.254
    "2002:7f00:0001::1",
    "2002:a9fe:a9fe::1",
    # Teredo embedding client 127.0.0.1 (0x7f000001 XOR 0xffffffff == 0x80fffffe)
    "2001:0000:0000:0000:0000:ffff:80ff:fffe",
    # NAT64 Well-Known Prefix (64:ff9b::/96) embedding self-protected & Local-Use Prefix (64:ff9b:1::/48)
    "64:ff9b::169.254.169.254",
    "64:ff9b::127.0.0.1",
    "64:ff9b:1::169.254.169.254",
    # SIIT IPv4-Translated Prefix (::ffff:0:0:0/96)
    "::ffff:0:169.254.169.254",
    "::ffff:0:127.0.0.1",
    # IPv6 cloud metadata & additional IPv4 metadata / 0.0.0.0/8
    "fd00:ec2::254",
    "169.254.170.2",
    "169.254.169.253",
    "0.0.0.1",
    # Deprecated IPv4-compatible IPv6 (::/96) even with public IPv4 tail
    "::93.184.216.34",
]


@pytest.mark.parametrize("raw_ip", BLOCKED_DEFAULT_IPS)
def test_check_ip_allowed_blocks_non_global_and_special_ranges(raw_ip: str) -> None:
    """V-06 / SR-79: Fixed self-protection denies loopback, metadata, link-local, multicast, broadcast, and mapped forms."""
    ip = validate_ip_literal(raw_ip)
    with pytest.raises(TargetDeniedError):
        check_ip_allowed(ip)


@pytest.mark.parametrize(
    "public_ip",
    [
        "93.184.216.34",
        "1.1.1.1",
        "8.8.8.8",
        "2606:2800:220:1:248:1893:25c8:1946",
    ],
)
def test_check_ip_allowed_permits_global_unicast(public_ip: str) -> None:
    ip = validate_ip_literal(public_ip)
    check_ip_allowed(ip)
    pinned = resolve_and_pin_target(public_ip)
    assert pinned.pinned_ip == str(ip)
    assert str(pinned) == str(ip)


@pytest.mark.parametrize(
    "malformed_ip",
    [
        "0177.0.0.1",
        "012.0.0.1",
        "0x7f000001",
        "0x7f.0.0.1",
        "2130706433",
        "127.1",
        "fe80::1%eth0",
        "::1%lo",
        "[::1]",
        "1.1.1.1:80",
        " 1.1.1.1",
        "1.1.1.1\n",
        "1.1.1.1\u00a0",
    ],
)
def test_validate_ip_literal_rejects_obfuscated_and_noncanonical_forms(
    malformed_ip: str,
) -> None:
    """V-06: Octal, hex, single-int, short-form, zone-ID, bracketed, and port-suffixed IPs rejected."""
    with pytest.raises(TargetValidationError):
        validate_ip_literal(malformed_ip)


@pytest.mark.parametrize(
    "always_denied",
    [
        "169.254.169.254",
        "169.254.170.2",
        "169.254.169.253",
        "0.0.0.0",
        "0.0.0.1",
        "0.1.2.3",
        "::",
        "255.255.255.255",
        "224.0.0.1",
        "ff02::1",
        "fd00:ec2::254",
        "::ffff:169.254.169.254",
        "::ffff:169.254.170.2",
        "::ffff:0.0.0.1",
        "::ffff:0:169.254.169.254",
        "64:ff9b::169.254.169.254",
        "64:ff9b:1::169.254.169.254",
        "::93.184.216.34",
    ],
)
def test_allowed_cidrs_never_overrides_hard_deny_list(always_denied: str) -> None:
    """V-06 / H-01: Even broad MCP_ALLOWED_CIDRS never permits metadata, NAT64/SIIT metadata, deprecated ::/96, 0.0.0.0/8, multicast, unspecified, or broadcast."""
    broad_allow = (
        ipaddress.ip_network("0.0.0.0/0"),
        ipaddress.ip_network("::/0"),
        ipaddress.ip_network("fd00::/8"),
        ipaddress.ip_network("64:ff9b::/96"),
        ipaddress.ip_network("64:ff9b:1::/48"),
        ipaddress.ip_network("169.254.169.254/32"),
        ipaddress.ip_network("224.0.0.0/4"),
        ipaddress.ip_network("ff00::/8"),
    )
    ip = validate_ip_literal(always_denied)
    with pytest.raises(TargetDeniedError):
        check_ip_allowed(ip, allowed_cidrs=broad_allow)


def test_ipv6_imds_denied_even_with_fd00_allowed_cidr() -> None:
    """H-01: fd00:ec2::254 is hard-denied even when MCP_ALLOWED_CIDRS=fd00::/8."""
    cfg = load_config({"MCP_ALLOWED_CIDRS": "fd00::/8"})
    with pytest.raises(TargetDeniedError):
        check_ip_allowed(validate_ip_literal("fd00:ec2::254"), allowed_cidrs=cfg.allowed_cidrs)
    with pytest.raises(TargetDeniedError):
        resolve_and_pin_target("fd00:ec2::254", allowed_cidrs=cfg.allowed_cidrs)


@pytest.mark.parametrize(
    "nat64_local_ip",
    [
        "64:ff9b:1:a9fe:a9:fe00:808:808",
        "64:ff9b:1::8.8.8.8",
        "64:ff9b:1::169.254.169.254",
    ],
)
def test_nat64_local_use_prefix_unconditionally_hard_denied(nat64_local_ip: str) -> None:
    """NR-H1: 64:ff9b:1::/48 is unconditionally hard-denied even when in MCP_ALLOWED_CIDRS."""
    cfg = load_config({"MCP_ALLOWED_CIDRS": "64:ff9b:1::/48,::/0,0.0.0.0/0"})
    ip = validate_ip_literal(nat64_local_ip)
    with pytest.raises(TargetDeniedError):
        check_ip_allowed(ip, allowed_cidrs=cfg.allowed_cidrs)
    with pytest.raises(TargetDeniedError):
        resolve_and_pin_target(nat64_local_ip, allowed_cidrs=cfg.allowed_cidrs)


@pytest.mark.parametrize(
    "obfuscated",
    [
        "127.0.0.0x1",
        "93.184.0xd822",
        "0177.0.0.1",
        "0x7f.0.0.1",
        "0x7f000001",
        "2130706433",
        "127.1",
    ],
)
def test_mixed_radix_and_numeric_obfuscated_ipv4_rejected(obfuscated: str) -> None:
    """M-03: Mixed-radix and all-numeric obfuscated IPv4 tokens rejected in hostname & target resolution."""
    with pytest.raises(TargetValidationError):
        validate_hostname(obfuscated)
    with pytest.raises(TargetValidationError):
        resolve_and_pin_target(obfuscated, resolver=lambda _: ["93.184.216.34"])


def test_allowed_cidrs_opt_in_permits_configured_private_subnet_only() -> None:
    allowed = (
        ipaddress.ip_network("10.10.0.0/16"),
        ipaddress.ip_network("fd00:abcd::/32"),
    )
    check_ip_allowed(validate_ip_literal("10.10.5.20"), allowed_cidrs=allowed)
    check_ip_allowed(validate_ip_literal("fd00:abcd::1"), allowed_cidrs=allowed)

    with pytest.raises(TargetDeniedError):
        check_ip_allowed(validate_ip_literal("10.20.5.20"), allowed_cidrs=allowed)
    with pytest.raises(TargetDeniedError):
        check_ip_allowed(validate_ip_literal("192.168.1.1"), allowed_cidrs=allowed)
    with pytest.raises(TargetDeniedError):
        check_ip_allowed(validate_ip_literal("127.0.0.1"), allowed_cidrs=allowed)


def test_validate_hostname_rules() -> None:
    assert validate_hostname("example.com") == "example.com"
    assert validate_hostname("example.com.") == "example.com"
    assert validate_hostname("sub-1.example.co.uk", require_domain=True) == "sub-1.example.co.uk"

    for bad in (
        "",
        "-leading.example.com",
        "trailing-.example.com",
        "+flag.example.com",
        "@1.1.1.1",
        "bad..example.com",
        "bad host.com",
        "bad;id.com",
        "exämple.com",
        "a" * 64 + ".com",
        ("a" * 60 + ".") * 5 + "com",
    ):
        with pytest.raises(TargetValidationError):
            validate_hostname(bad)

    for not_a_domain in ("localhost", "93.184.216.34", "foo.123", "123.456"):
        with pytest.raises(TargetValidationError):
            validate_hostname(not_a_domain, require_domain=True)


@pytest.mark.parametrize(
    "mixed_answers",
    [
        ["93.184.216.34", "127.0.0.1"],
        ["93.184.216.34", "169.254.169.254"],
        ["10.0.0.1", "127.0.0.1"],
        ["93.184.216.34", "::ffff:127.0.0.1"],
        ["2606:2800:220:1:248:1893:25c8:1946", "fe80::1"],
    ],
)
def test_resolve_and_pin_rejects_mixed_public_and_private_answers(
    mixed_answers: list[str],
) -> None:
    """V-07: If ANY DNS answer violates policy, the entire request is denied."""
    with pytest.raises(TargetDeniedError):
        resolve_and_pin_target("dual.example.com", resolver=lambda _: mixed_answers)

    with pytest.raises(TargetDeniedError):
        resolve_and_pin_target(
            "dual.example.com",
            allowed_cidrs=(ipaddress.ip_network("93.184.216.0/24"),),
            resolver=lambda _: ["93.184.216.34", "10.0.0.5"],
        )


def test_resolve_and_pin_rejects_empty_resolution() -> None:
    with pytest.raises(TargetResolutionError):
        resolve_and_pin_target("nxdomain.example.com", resolver=lambda _: [])


def test_resolve_and_pin_resolves_once_and_pins_numeric_ip() -> None:
    """V-07: Hostname is resolved exactly once and pinned to canonical numeric IP."""
    calls = 0

    def rebinding_resolver(host: str) -> list[str]:
        nonlocal calls
        calls += 1
        assert host == "example.com"
        if calls == 1:
            return ["93.184.216.34", "93.184.216.35"]
        return ["127.0.0.1"]

    pinned = resolve_and_pin_target("example.com", resolver=rebinding_resolver)
    assert calls == 1
    assert pinned.pinned_ip == "93.184.216.34"
    assert str(pinned) == "93.184.216.34"


def _target_key(tool_name: str) -> str:
    props = TOOL_INPUT_SCHEMAS[tool_name]["properties"]
    for key, spec in props.items():
        if spec.get("type") == "string" and "enum" not in spec:
            return key
    raise AssertionError(f"No string target field found for {tool_name}: {props}")


@pytest.mark.parametrize("tool_name", ["ping", "nmap_scan", "tracepath"])
def test_execute_tool_passes_pinned_numeric_ip_not_hostname(tool_name: str) -> None:
    """V-07: Child subprocess receives the pinned numeric IP and resolver is invoked once."""
    cfg = load_config({})
    limiter = ConcurrencyLimiter()
    resolve_calls = 0
    captured_argv: list[str] = []

    def one_shot_resolver(host: str) -> list[str]:
        nonlocal resolve_calls
        resolve_calls += 1
        if resolve_calls == 1:
            return ["93.184.216.34"]
        return ["127.0.0.1"]

    async def capture_runner(argv: list[str], **kwargs: Any) -> CommandResult:
        captured_argv.extend(argv)
        return CommandResult(exit_code=0, stdout="ok\n", stderr="", truncated=False)

    args: dict[str, Any] = {_target_key(tool_name): "example.com"}
    if tool_name == "nmap_scan":
        args["ports"] = [443]

    res = asyncio.run(
        execute_tool(
            tool_name,
            args,
            cfg,
            limiter,
            runner=capture_runner,
            resolver=one_shot_resolver,
        )
    )
    assert res["ok"] is True
    assert resolve_calls == 1
    assert "93.184.216.34" in captured_argv
    assert "example.com" not in captured_argv


def test_execute_tool_denies_ssrf_hostname_without_running_child() -> None:
    cfg = load_config({})
    limiter = ConcurrencyLimiter()
    ran = False

    async def spy_runner(*args: Any, **kwargs: Any) -> CommandResult:
        nonlocal ran
        ran = True
        return CommandResult(exit_code=0, stdout="", stderr="", truncated=False)

    res = asyncio.run(
        execute_tool(
            "nmap_scan",
            {_target_key("nmap_scan"): "rebind.example.com", "ports": [80]},
            cfg,
            limiter,
            runner=spy_runner,
            resolver=lambda _: ["93.184.216.34", "169.254.169.254"],
        )
    )
    assert ran is False
    assert res["ok"] is False
    assert res["error"]["code"] == "TARGET_DENIED"


@pytest.mark.parametrize("site_local_ip", ["fec0::1", "fec0:0:0:ffff::1", "feff::1"])
def test_deprecated_ipv6_site_local_denied_by_default_and_allowed_via_cidrs(
    site_local_ip: str,
) -> None:
    """QA-S4-02 / build k: fec0::/10 is allowed when allowed_cidrs is empty, restricted when allowed_cidrs is set."""
    ip = validate_ip_literal(site_local_ip)
    check_ip_allowed(ip)

    with pytest.raises(TargetDeniedError):
        check_ip_allowed(ip, allowed_cidrs=(ipaddress.ip_network("2001:db8::/32"),))

    allowed = (ipaddress.ip_network("fec0::/10"),)
    check_ip_allowed(ip, allowed_cidrs=allowed)


@pytest.mark.parametrize("underscore_name", ["_dmarc.example.com", "_sip._tcp.example.com"])
def test_validate_hostname_underscore_labels_opt_in_only(underscore_name: str) -> None:
    """QA-S4-04: Underscore DNS labels succeed with allow_underscores=True and fail by default."""
    assert validate_hostname(underscore_name, allow_underscores=True) == underscore_name

    with pytest.raises(TargetValidationError):
        validate_hostname(underscore_name)

    with pytest.raises(TargetValidationError):
        validate_hostname(underscore_name, allow_underscores=False)


def test_validate_hostname_allows_0x0_st_while_rejecting_hex_ips() -> None:
    """QA-S4-08: Real 0x-prefixed domain 0x0.st succeeds while hex/mixed-radix IPs remain rejected."""
    assert validate_hostname("0x0.st") == "0x0.st"
    pinned = resolve_and_pin_target("0x0.st", resolver=lambda _: ["93.184.216.34"])
    assert pinned.pinned_ip == "93.184.216.34"
    assert str(pinned) == "93.184.216.34"

    for hex_ip in ("0x7f000001", "127.0.0.0x1"):
        with pytest.raises(TargetValidationError):
            validate_hostname(hex_ip)
        with pytest.raises(TargetValidationError):
            resolve_and_pin_target(hex_ip, resolver=lambda _: ["93.184.216.34"])


@pytest.mark.parametrize("cidr", ["0.0.0.0/8", "fe80::/64", "2001::/32"])
def test_cidr_self_protection_precedes_prefix_floor(cidr: str) -> None:
    from netrecon_mcp.targets import validate_cidr_target

    with pytest.raises(TargetDeniedError):
        validate_cidr_target(cidr)


@pytest.mark.parametrize("cidr", ["10.0.0.0/23", "2400::/119"])
def test_cidr_prefix_floor_rejects_large_networks(cidr: str) -> None:
    from netrecon_mcp.targets import validate_cidr_target

    with pytest.raises(TargetValidationError):
        validate_cidr_target(cidr)


@pytest.mark.parametrize("cidr", ["10.0.0.0/24", "2400::/120"])
def test_cidr_prefix_floor_accepts_boundary(cidr: str) -> None:
    from netrecon_mcp.targets import validate_cidr_target

    assert validate_cidr_target(cidr) == cidr


@pytest.mark.parametrize("address", [
    "10.0.0.1", "100.64.0.1", "fd00::1", "127.0.0.1", "169.254.1.1",
    "169.254.169.254", "224.0.0.1", "198.51.100.43", "2001:db8::1",
    "fec0::1", "192.88.99.1", "::ffff:10.0.0.1",
])
def test_whois_referral_rejects_non_public_addresses(address: str) -> None:
    from netrecon_mcp.targets import check_ip_public_referral

    with pytest.raises(TargetDeniedError):
        check_ip_public_referral(ipaddress.ip_address(address))


@pytest.mark.parametrize("address", ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"])
def test_whois_referral_accepts_public_addresses(address: str) -> None:
    from netrecon_mcp.targets import check_ip_public_referral

    check_ip_public_referral(ipaddress.ip_address(address))
