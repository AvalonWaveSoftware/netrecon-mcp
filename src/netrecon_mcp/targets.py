"""Validate targets, enforce fixed self-protection, and pin DNS results to numeric addresses."""

from __future__ import annotations

import ipaddress
import re
import socket
from collections.abc import Callable, Sequence
from dataclasses import dataclass

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


class TargetValidationError(ValueError):
    pass


class TargetDeniedError(ValueError):
    resolved_ip: str | None = None


class TargetResolutionError(ValueError):
    pass


@dataclass(frozen=True)
class PinnedTarget:
    """Resolved and policy-validated target pinned to a canonical numeric IP."""

    original_target: str
    pinned_ip: str
    all_ips: tuple[str, ...]
    family: int

    def __str__(self) -> str:
        return self.pinned_ip


_NUMERIC_LABEL = re.compile(r"\A(?:0x[0-9a-f]+|[0-9]+)\Z")
_LABEL_STRICT = re.compile(r"\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")
_LABEL_UNDERSCORE = re.compile(r"\A[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\Z")
_PREFIX_LEN_RE = re.compile(r"\A(?:0|[1-9][0-9]{0,2})\Z")

_IPV4_MAPPED_PREFIX = ipaddress.IPv6Network("::ffff:0:0/96")
_NAT64_WKP = ipaddress.IPv6Network("64:ff9b::/96")
_NAT64_LOCAL = ipaddress.IPv6Network("64:ff9b:1::/48")
_SIIT_TRANSLATED = ipaddress.IPv6Network("::ffff:0:0:0/96")
_SIXTOFOUR_PREFIX = ipaddress.IPv6Network("2002::/16")
_DEPRECATED_SITELOCAL_V6 = ipaddress.ip_network("fec0::/10")
_RELAY_6TO4_V4 = ipaddress.ip_network("192.88.99.0/24")
_IPV4_COMPAT_PREFIX = ipaddress.IPv6Network("::/96")

# Fixed, non-overridable self-protection block (loopback, link-local,
# cloud metadata, unspecified, multicast, broadcast).
SELF_PROTECTION_V4: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("169.254.169.253/32"),
    ipaddress.IPv4Network("169.254.169.254/32"),
    ipaddress.IPv4Network("169.254.170.2/32"),
    ipaddress.IPv4Network("224.0.0.0/4"),
    ipaddress.IPv4Network("255.255.255.255/32"),
)

SELF_PROTECTION_V6: tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.IPv6Network("::/128"),
    ipaddress.IPv6Network("::1/128"),
    ipaddress.IPv6Network("fe80::/10"),
    ipaddress.IPv6Network("fd00:ec2::254/128"),
    ipaddress.IPv6Network("ff00::/8"),
    ipaddress.IPv6Network("2001::/32"),
    _NAT64_LOCAL,
    _IPV4_COMPAT_PREFIX,
)


def _build_mapped_v6_blocks() -> tuple[ipaddress.IPv6Network, ...]:
    blocks: list[ipaddress.IPv6Network] = list(SELF_PROTECTION_V6)
    mapped_base = int(_IPV4_MAPPED_PREFIX.network_address)
    nat64_base = int(_NAT64_WKP.network_address)
    siit_base = int(_SIIT_TRANSLATED.network_address)
    sixtofour_base = int(_SIXTOFOUR_PREFIX.network_address)
    for net in SELF_PROTECTION_V4:
        v4_int = int(net.network_address)
        v6_prefix = 96 + net.prefixlen
        blocks.append(ipaddress.IPv6Network((mapped_base | v4_int, v6_prefix)))
        blocks.append(ipaddress.IPv6Network((nat64_base | v4_int, v6_prefix)))
        blocks.append(ipaddress.IPv6Network((siit_base | v4_int, v6_prefix)))
        blocks.append(
            ipaddress.IPv6Network((sixtofour_base | (v4_int << 80), 16 + net.prefixlen))
        )
    return tuple(blocks)


SELF_PROTECTION_V6_ALL: tuple[ipaddress.IPv6Network, ...] = _build_mapped_v6_blocks()

# Backwards-compatible aliases referenced by existing modules/tests.
_HARD_DENY_V4 = SELF_PROTECTION_V4
_HARD_DENY_V6 = SELF_PROTECTION_V6


def _is_numeric_ip_like(name: str) -> bool:
    return all(_NUMERIC_LABEL.fullmatch(lbl.lower()) is not None for lbl in name.split("."))


def _normalize_allowed_cidrs(
    allowed_cidrs: Sequence[IPNetwork | str],
) -> tuple[IPNetwork, ...]:
    if not allowed_cidrs:
        return ()
    normalized: list[IPNetwork] = []
    for entry in allowed_cidrs:
        if isinstance(entry, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
            normalized.append(entry)
        elif isinstance(entry, str):
            try:
                normalized.append(ipaddress.ip_network(entry, strict=True))
            except ValueError as exc:
                raise TargetValidationError("Invalid allowed CIDR") from exc
        else:
            raise TargetValidationError("Invalid allowed CIDR")
    return tuple(normalized)


def validate_ip_literal(value: str) -> IPAddress:
    if (
        not isinstance(value, str)
        or not value
        or not value.isascii()
        or any(c in value for c in "%[]")
        or any(ord(c) <= 32 or ord(c) == 127 for c in value)
    ):
        raise TargetValidationError("Invalid IP literal")
    try:
        ip = ipaddress.ip_address(value)
    except ValueError as exc:
        raise TargetValidationError("Invalid IP literal") from exc
    return ip


def validate_hostname(
    value: str,
    *,
    require_domain: bool = False,
    allow_underscores: bool = False,
) -> str:
    if not isinstance(value, str) or not value.isascii() or not value:
        raise TargetValidationError("Invalid hostname")
    if value[0] in ("-", "+", "@"):
        raise TargetValidationError("Invalid hostname")
    if any(ord(c) <= 32 or ord(c) == 127 for c in value):
        raise TargetValidationError("Invalid hostname")
    name = value.removesuffix(".")
    if not name or len(name) > 253 or len(value) > 254:
        raise TargetValidationError("Invalid hostname")
    labels = name.split(".")
    pattern = _LABEL_UNDERSCORE if allow_underscores else _LABEL_STRICT
    if any(pattern.fullmatch(label) is None for label in labels):
        raise TargetValidationError("Invalid hostname")
    if _is_numeric_ip_like(name):
        raise TargetValidationError("Invalid hostname")
    if require_domain:
        try:
            ipaddress.ip_address(name)
        except ValueError:
            pass
        else:
            raise TargetValidationError("A domain name is required")
        if len(labels) < 2 or labels[-1].isdigit():
            raise TargetValidationError("A domain name is required")
    return name.lower()


def _extract_embedded_v4(ip: ipaddress.IPv6Address) -> list[ipaddress.IPv4Address]:
    embedded: list[ipaddress.IPv4Address] = []
    if ip.ipv4_mapped is not None:
        embedded.append(ip.ipv4_mapped)
    if ip in _NAT64_WKP or ip in _SIIT_TRANSLATED:
        embedded.append(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
    if ip.sixtofour is not None:
        embedded.append(ip.sixtofour)
    if ip.teredo is not None:
        embedded.extend(ip.teredo)
    return embedded


def _is_self_protected(address: IPAddress) -> bool:
    if isinstance(address, ipaddress.IPv4Address):
        return (
            address.is_unspecified
            or address.is_loopback
            or address.is_link_local
            or address.is_multicast
            or any(address in net for net in SELF_PROTECTION_V4)
        )
    if address in _NAT64_LOCAL:
        return True
    if int(address) >> 32 == 0 and int(address) > 1:
        return True
    return (
        address.is_unspecified
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or any(address in net for net in SELF_PROTECTION_V6)
    )


def check_ip_allowed(
    ip: IPAddress,
    allowed_cidrs: Sequence[IPNetwork | str] = (),
) -> None:
    """Enforce fixed self-protection block (always wins) and optional allowed_cidrs restriction."""
    if not isinstance(ip, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        raise TargetDeniedError("Target address denied")

    embedded: list[ipaddress.IPv4Address] = []
    if isinstance(ip, ipaddress.IPv6Address):
        if ip in _NAT64_LOCAL:
            raise TargetDeniedError("Target address denied")
        if int(ip) >> 32 == 0 and int(ip) > 1:
            raise TargetDeniedError("Target address denied")
        embedded = _extract_embedded_v4(ip)

    addresses: list[IPAddress] = [ip, *embedded]
    for address in addresses:
        if _is_self_protected(address):
            raise TargetDeniedError("Target address denied")

    # Default policy: allow all public and private targets outside the fixed
    # self-protection block. When allowed_cidrs is configured, require every
    # address representation to fall within an allowed CIDR.
    normalized_cidrs = _normalize_allowed_cidrs(allowed_cidrs)
    if normalized_cidrs:
        for address in addresses:
            if not any(
                address.version == net.version and address in net
                for net in normalized_cidrs
            ):
                raise TargetDeniedError("Target address denied")


def check_ip_public_referral(ip: IPAddress) -> None:
    """Require a public address and public embedded IPv4 representations."""
    check_ip_allowed(ip, ())
    addresses: list[IPAddress] = [ip]
    if isinstance(ip, ipaddress.IPv6Address):
        addresses.extend(_extract_embedded_v4(ip))
    for addr in addresses:
        if (addr.is_multicast or not addr.is_global
                or isinstance(addr, ipaddress.IPv6Address) and addr in _DEPRECATED_SITELOCAL_V6
                or isinstance(addr, ipaddress.IPv4Address) and addr in _RELAY_6TO4_V4):
            raise TargetDeniedError("WHOIS referral target denied")


def validate_ip_policy(
    ip_str: str,
    allowed_cidrs: Sequence[IPNetwork | str] = (),
) -> str:
    """Validate an IP literal string against fixed self-protection and optional allowed_cidrs."""
    ip = validate_ip_literal(ip_str)
    check_ip_allowed(ip, allowed_cidrs)
    return str(ip)


def validate_cidr_target(
    cidr_str: str,
    allowed_cidrs: Sequence[IPNetwork | str] = (),
) -> str:
    """Validate a CIDR target against self-protection overlaps and optional allowed_cidrs."""
    if (
        not isinstance(cidr_str, str)
        or not cidr_str
        or not cidr_str.isascii()
        or cidr_str[0] in ("-", "+", "@")
        or "/" not in cidr_str
        or any(ord(c) <= 32 or ord(c) == 127 for c in cidr_str)
    ):
        raise TargetValidationError("Invalid CIDR target")

    parts = cidr_str.split("/")
    if len(parts) != 2:
        raise TargetValidationError("Invalid CIDR target")
    ip_part, prefix_part = parts
    if _PREFIX_LEN_RE.fullmatch(prefix_part) is None:
        raise TargetValidationError("Invalid CIDR target")

    ip = validate_ip_literal(ip_part)
    prefix_len = int(prefix_part)
    max_prefix = 32 if ip.version == 4 else 128
    min_prefix = 24 if ip.version == 4 else 120
    if not 0 <= prefix_len <= max_prefix:
        raise TargetValidationError("Invalid CIDR target")

    try:
        network: IPNetwork = ipaddress.ip_network(f"{ip}/{prefix_len}", strict=False)
    except ValueError as exc:
        raise TargetValidationError("Invalid CIDR target") from exc

    if isinstance(network, ipaddress.IPv4Network):
        for blocked_v4 in SELF_PROTECTION_V4:
            if network.overlaps(blocked_v4):
                raise TargetDeniedError("Target CIDR denied")
    else:
        for blocked_v6 in SELF_PROTECTION_V6_ALL:
            if network.overlaps(blocked_v6):
                raise TargetDeniedError("Target CIDR denied")

    if prefix_len < min_prefix:
        raise TargetValidationError("Invalid CIDR target")

    normalized_cidrs = _normalize_allowed_cidrs(allowed_cidrs)
    if normalized_cidrs and not any(
        network.version == allowed.version and network.subnet_of(allowed)
        for allowed in normalized_cidrs
    ):
        raise TargetDeniedError("Target CIDR denied")

    if isinstance(network, ipaddress.IPv6Network):
        try:
            for addr in network:
                check_ip_allowed(addr, normalized_cidrs)
        except TargetDeniedError as exc:
            raise TargetDeniedError("Target CIDR denied") from exc

    return str(network)


def resolve_and_pin_target(
    target: str,
    allowed_cidrs: Sequence[IPNetwork | str] = (),
    resolver: Callable[[str], Sequence[str]] | None = None,
    *,
    extra_policy: Callable[[IPAddress], None] | None = None,
    max_answers: int = 32,
) -> PinnedTarget:
    """Validate target, resolve all DNS answers if hostname, enforce policy on every answer, and pin."""
    try:
        ip = validate_ip_literal(target)
    except TargetValidationError:
        name = validate_hostname(target)
        # Numeric-looking invalid addresses must not be reinterpreted by DNS.
        if _is_numeric_ip_like(name):
            raise TargetValidationError("Invalid target") from None
        try:
            answers = (
                resolver(name)
                if resolver is not None
                else (
                    item[4][0]
                    for item in socket.getaddrinfo(
                        name, None, family=socket.AF_UNSPEC, proto=socket.IPPROTO_TCP
                    )
                )
            )
            addresses: list[IPAddress] = []
            for item in answers:
                if len(addresses) >= max_answers:
                    raise TargetResolutionError("Too many DNS answers")
                addresses.append(validate_ip_literal(item))
        except TargetResolutionError:
            raise
        except TargetValidationError as exc:
            raise TargetResolutionError("Invalid DNS response") from exc
        except (OSError, ValueError, TypeError) as exc:
            raise TargetResolutionError("Target resolution failed") from exc

        if not addresses:
            raise TargetResolutionError("Target resolution failed") from None

        for resolved_ip in addresses:
            try:
                check_ip_allowed(resolved_ip, allowed_cidrs)
                if extra_policy is not None:
                    extra_policy(resolved_ip)
            except TargetDeniedError as exc:
                exc.resolved_ip = str(resolved_ip)
                raise

        deduped = tuple(dict.fromkeys(str(addr) for addr in addresses))
        first = addresses[0]
        family = socket.AF_INET if first.version == 4 else socket.AF_INET6
        return PinnedTarget(
            original_target=name,
            pinned_ip=str(first),
            all_ips=deduped,
            family=family,
        )

    try:
        check_ip_allowed(ip, allowed_cidrs)
        if extra_policy is not None:
            extra_policy(ip)
    except TargetDeniedError as exc:
        exc.resolved_ip = str(ip)
        raise
    canonical = str(ip)
    family = socket.AF_INET if ip.version == 4 else socket.AF_INET6
    return PinnedTarget(
        original_target=target,
        pinned_ip=canonical,
        all_ips=(canonical,),
        family=family,
    )


def validate_resolver_target(
    host_or_ip: str,
    allowed_cidrs: Sequence[IPNetwork | str] = (),
    resolver: Callable[[str], Sequence[str]] | None = None,
) -> str:
    """Validate and pin a resolver or referral server host/IP, returning the pinned IP string."""
    pinned = resolve_and_pin_target(host_or_ip, allowed_cidrs=allowed_cidrs, resolver=resolver)
    return pinned.pinned_ip
