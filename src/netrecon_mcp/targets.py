"""Validate targets and pin DNS results to authorized numeric addresses."""
import ipaddress
import re
import socket
from collections.abc import Callable, Sequence


class TargetValidationError(ValueError):
    pass


class TargetDeniedError(ValueError):
    pass


class TargetResolutionError(ValueError):
    pass


_NUMERIC_LABEL = re.compile(r"(?:0x[0-9a-f]+|[0-9]+)")
_NAT64_WKP = ipaddress.IPv6Network("64:ff9b::/96")
_NAT64_LOCAL = ipaddress.IPv6Network("64:ff9b:1::/48")
_SIIT_TRANSLATED = ipaddress.IPv6Network("::ffff:0:0:0/96")
_HARD_DENY_V4 = (
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("169.254.169.253/32"),
    ipaddress.IPv4Network("169.254.169.254/32"),
    ipaddress.IPv4Network("169.254.170.2/32"),
    ipaddress.IPv4Network("255.255.255.255/32"),
)
_HARD_DENY_V6 = (
    ipaddress.IPv6Network("fd00:ec2::254/128"),
)


def _is_numeric_ip_like(name: str) -> bool:
    return all(_NUMERIC_LABEL.fullmatch(lbl.lower()) for lbl in name.split("."))


def validate_ip_literal(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    if not isinstance(value, str) or not value.isascii() or any(c in value for c in "%[]"):
        raise TargetValidationError("Invalid IP literal")
    try:
        ip = ipaddress.ip_address(value)
    except ValueError as exc:
        raise TargetValidationError("Invalid IP literal") from exc
    return ip


def validate_hostname(value: str, *, require_domain: bool = False,
                      allow_underscores: bool = False) -> str:
    if not isinstance(value, str) or not value.isascii() or not value:
        raise TargetValidationError("Invalid hostname")
    name = value.removesuffix(".")
    if not name or len(name) > 253 or len(value) > 254:
        raise TargetValidationError("Invalid hostname")
    labels = name.split(".")
    label_pattern = (r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?"
                     if allow_underscores else
                     r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
    if any(not re.fullmatch(label_pattern, x) for x in labels):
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


def check_ip_allowed(ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
                     allowed_cidrs: Sequence[ipaddress.IPv4Network | ipaddress.IPv6Network] = ()) -> None:
    if not isinstance(ip, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        raise TargetDeniedError("Target address denied")
    embedded: list[ipaddress.IPv4Address] = []
    if isinstance(ip, ipaddress.IPv6Address):
        if ip in _NAT64_LOCAL:
            raise TargetDeniedError("Target address denied")
        if int(ip) >> 32 == 0 and int(ip) > 1:
            raise TargetDeniedError("Target address denied")
        if ip.ipv4_mapped:
            embedded.append(ip.ipv4_mapped)
        if ip in _NAT64_WKP or ip in _SIIT_TRANSLATED:
            embedded.append(ipaddress.IPv4Address(int(ip) & 0xffffffff))
        if ip.sixtofour:
            embedded.append(ip.sixtofour)
        if ip.teredo:
            embedded.extend(ip.teredo)
    addresses = [ip, *embedded]
    for address in addresses:
        if (address.is_unspecified or address.is_multicast
                or (isinstance(address, ipaddress.IPv4Address)
                    and any(address in net for net in _HARD_DENY_V4))
                or (isinstance(address, ipaddress.IPv6Address)
                    and any(address in net for net in _HARD_DENY_V6))):
            raise TargetDeniedError("Target address denied")
        explicitly_allowed = any(address.version == net.version and address in net
                                 for net in allowed_cidrs)
        if not explicitly_allowed and (not address.is_global or address.is_reserved
                                       or (isinstance(address, ipaddress.IPv6Address)
                                           and address.is_site_local)
                                       or address.is_loopback or address.is_link_local):
            raise TargetDeniedError("Target address denied")


def resolve_and_pin_target(target: str,
                           allowed_cidrs: Sequence[ipaddress.IPv4Network | ipaddress.IPv6Network] = (),
                           resolver: Callable[[str], Sequence[str]] | None = None, *,
                           extra_policy: Callable | None = None, max_answers: int = 32) -> str:
    try:
        ip = validate_ip_literal(target)
    except TargetValidationError:
        name = validate_hostname(target)
        # Numeric-looking invalid addresses must not be reinterpreted by DNS.
        if _is_numeric_ip_like(name):
            raise TargetValidationError("Invalid target") from None
        try:
            answers = (resolver(name) if resolver is not None else
                       (item[4][0] for item in socket.getaddrinfo(
                           name, None, proto=socket.IPPROTO_TCP)))
            addresses = []
            for item in answers:
                if len(addresses) >= max_answers:
                    raise TargetResolutionError("Too many DNS answers")
                addresses.append(validate_ip_literal(item))
        except TargetValidationError as exc:
            raise TargetResolutionError("Invalid DNS response") from exc
        except (OSError, ValueError, TypeError) as exc:
            raise TargetResolutionError("Target resolution failed") from exc
        if not addresses:
            raise TargetResolutionError("Target resolution failed") from None
        for ip in addresses:
            check_ip_allowed(ip, allowed_cidrs)
            if extra_policy is not None:
                extra_policy(ip)
        return str(addresses[0])
    check_ip_allowed(ip, allowed_cidrs)
    if extra_policy is not None:
        extra_policy(ip)
    return str(ip)
