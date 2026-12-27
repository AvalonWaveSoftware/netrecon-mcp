"""Fixed command construction, subprocess egress gate, and tool dispatch."""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import os
import re
import stat
import threading
import time
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from .config import Config
from .http_check import run_http_check
from .runner import BusyError, CommandTimeoutError, ConcurrencyLimiter, run_command
from .sanitize import emit_audit_event, sanitize_url_for_audit
from .schemas import TOOL_NAMES, InputValidationError, validate_tool_input
from .targets import (
    PinnedTarget,
    TargetDeniedError,
    TargetResolutionError,
    TargetValidationError,
    check_ip_allowed,
    check_ip_public_referral,
    resolve_and_pin_target,
    validate_cidr_target,
    validate_hostname,
    validate_ip_literal,
)

logger = logging.getLogger(__name__)

TOOL_LIMITS: dict[str, tuple[float, int, int]] = {
    "http_check": (20.0, 0, 0),
    "ping": (12.0, 16384, 8192),
    "nmap_scan": (30.0, 65536, 8192),
    "dig_lookup": (8.0, 32768, 8192),
    "whois_lookup": (15.0, 65536, 8192),
    "tracepath": (30.0, 32768, 8192),
}

_DNS_EXECUTOR = ThreadPoolExecutor(max_workers=8, thread_name_prefix="netrecon-dns")
_DNS_SLOTS = threading.BoundedSemaphore(8)
_PASTA_RESOLVER = ipaddress.IPv4Address("169.254.1.1")
_RESOLV_CONF_PATH = "/etc/resolv.conf"
_MAX_RESOLV_CONF_BYTES = 16384
_WHOIS_MAX_HOPS = 2

_TLD_WHOIS_SERVERS: dict[str, str] = {
    "com": "whois.verisign-grs.com",
    "net": "whois.verisign-grs.com",
    "org": "whois.pir.org",
    "info": "whois.afilias.net",
    "io": "whois.nic.io",
    "dev": "whois.nic.google",
    "app": "whois.nic.google",
    "gov": "whois.dotgov.gov",
    "edu": "whois.educause.edu",
    "uk": "whois.nic.uk",
    "de": "whois.denic.de",
    "fr": "whois.nic.fr",
    "jp": "whois.jprs.jp",
    "au": "whois.auda.org.au",
    "ca": "whois.cira.ca",
    "nl": "whois.domain-registry.nl",
    "eu": "whois.eu",
    "us": "whois.nic.us",
    "co": "whois.registry.co",
    "ai": "whois.nic.ai",
}

_WHOIS_REFERRAL_RE = re.compile(
    r"\A[ \t]*(?:refer|whois|registrar[ \t]+whois[ \t]+server|referralserver)[ \t]*:[ \t]*(\S+)",
    re.IGNORECASE,
)


def configure_dns_pool(size: int) -> None:
    if type(size) is not int or not 8 <= size <= 32:
        raise ValueError("Invalid DNS pool size")
    global _DNS_EXECUTOR, _DNS_SLOTS
    _DNS_EXECUTOR.shutdown(wait=False)
    _DNS_EXECUTOR = ThreadPoolExecutor(max_workers=size, thread_name_prefix="netrecon-dns")
    _DNS_SLOTS = threading.BoundedSemaphore(size)


async def _resolve_with_timeout(
    target: str,
    allowed_cidrs: Any,
    resolver: Any,
    timeout_s: float,
    *,
    extra_policy: Any = None,
) -> PinnedTarget:
    try:
        ip = validate_ip_literal(target)
    except TargetValidationError:
        validate_hostname(target)
    else:
        check_ip_allowed(ip, allowed_cidrs)
        if extra_policy is not None:
            extra_policy(ip)
        return resolve_and_pin_target(target, allowed_cidrs, resolver)
    slots = _DNS_SLOTS
    if not slots.acquire(blocking=False):
        raise BusyError("DNS busy")
    try:
        future = _DNS_EXECUTOR.submit(
            resolve_and_pin_target, target, allowed_cidrs, resolver, extra_policy=extra_policy
        )
    except BaseException:
        slots.release()
        raise
    future.add_done_callback(lambda _: slots.release())
    try:
        return await asyncio.wait_for(asyncio.wrap_future(future), timeout=min(2.0, timeout_s))
    except TimeoutError as exc:
        raise CommandTimeoutError("Resolution timed out") from exc


def _read_resolv_conf_nameservers(path: str = _RESOLV_CONF_PATH) -> list[str]:
    """Read nameserver entries from resolv.conf using a bounded O_NOFOLLOW open."""
    if not isinstance(path, str) or not path or "\x00" in path:
        raise TargetDeniedError("No authorized DNS resolver configured")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        raise TargetDeniedError("Unable to read DNS resolver configuration") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise TargetDeniedError("Invalid DNS resolver configuration")
        buf = bytearray()
        while len(buf) < _MAX_RESOLV_CONF_BYTES:
            chunk = os.read(fd, _MAX_RESOLV_CONF_BYTES - len(buf))
            if not chunk:
                break
            buf.extend(chunk)
    except TargetDeniedError:
        raise
    except OSError as exc:
        raise TargetDeniedError("Unable to read DNS resolver configuration") from exc
    finally:
        os.close(fd)

    text = bytes(buf).decode("utf-8", errors="replace")
    nameservers: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        # Strip inline comments.
        for marker in ("#", ";"):
            if marker in line:
                line = line.split(marker, 1)[0].strip()
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "nameserver":
            nameservers.append(parts[1])
    return nameservers


def resolve_dig_server(
    server: str | None = None,
    allowed_cidrs: Any = (),
    resolver: Any = None,
    resolv_conf_path: str | None = None,
) -> str:
    """Resolve and validate the DNS server for dig_lookup, rejecting self-protected resolvers."""
    if server is not None:
        if not isinstance(server, str) or not server:
            raise TargetValidationError("Invalid DNS server")
        candidate = server.removeprefix("@")
        if not candidate:
            raise TargetValidationError("Invalid DNS server")
        pinned = resolve_and_pin_target(candidate, allowed_cidrs, resolver)
        return pinned.pinned_ip

    conf_path = _RESOLV_CONF_PATH if resolv_conf_path is None else resolv_conf_path
    nameservers = _read_resolv_conf_nameservers(conf_path)
    if not nameservers:
        raise TargetDeniedError("No authorized DNS resolver configured")

    validated_ips: list[str] = []
    for ns in nameservers:
        try:
            ip = validate_ip_literal(ns)
        except TargetValidationError as exc:
            raise TargetDeniedError("Invalid DNS resolver entry") from exc
        # Validate EVERY configured nameserver against fixed self-protection and allowed_cidrs.
        if ip != _PASTA_RESOLVER:
            check_ip_allowed(ip, allowed_cidrs)
        validated_ips.append(str(ip))

    return validated_ips[0]


def select_initial_whois_server(domain: str, configured_server: str | None = None) -> str:
    """Return the deterministic initial WHOIS server hostname for a validated domain."""
    if configured_server is not None:
        return configured_server
    tld = domain.rsplit(".", 1)[-1].lower()
    return _TLD_WHOIS_SERVERS.get(tld, "whois.iana.org")


def extract_whois_referral(stdout: str) -> str | None:
    """Extract a referral WHOIS host/IP from WHOIS output, rejecting unsafe schemes or ports."""
    for raw_line in stdout.splitlines():
        match = _WHOIS_REFERRAL_RE.match(raw_line)
        if match is None:
            continue
        raw_ref = match.group(1).strip().rstrip("/")
        if not raw_ref:
            continue
        lower_ref = raw_ref.lower()
        if lower_ref in {"n/a", "na", "none", "null", "unknown", "not", "undefined",
                         "-", "--", "none."}:
            return None
        if lower_ref.startswith(("http://", "https://")):
            continue
        if lower_ref.startswith("rwhois://"):
            raise TargetDeniedError("Unsupported WHOIS referral scheme")
        explicit_scheme = lower_ref.startswith("whois://")
        if explicit_scheme:
            raw_ref = raw_ref[8:]
        if not raw_ref:
            raise TargetDeniedError("Invalid WHOIS referral")
        explicit_syntax = False
        if raw_ref.startswith("["):
            explicit_syntax = True
            end = raw_ref.find("]")
            if end < 0:
                raise TargetDeniedError("Invalid WHOIS referral")
            host_part = raw_ref[1:end]
            rest = raw_ref[end + 1:]
            if rest and rest != ":43":
                raise TargetDeniedError("Invalid WHOIS referral port")
            try:
                ip = validate_ip_literal(host_part)
                if not isinstance(ip, ipaddress.IPv6Address):
                    raise TargetValidationError("Invalid referral")
            except TargetValidationError as exc:
                raise TargetDeniedError("Invalid WHOIS referral") from exc
        elif "[" in raw_ref or "]" in raw_ref:
            raise TargetDeniedError("Invalid WHOIS referral")
        elif raw_ref.count(":") == 1:
            explicit_syntax = True
            host_part, port_part = raw_ref.split(":", 1)
            if port_part != "43":
                raise TargetDeniedError("Invalid WHOIS referral port")
        else:
            host_part = raw_ref
        try:
            validate_ip_literal(host_part)
        except TargetValidationError:
            try:
                validate_hostname(host_part, require_domain=True)
            except TargetValidationError as exc:
                if explicit_scheme or explicit_syntax or ":" in host_part:
                    raise TargetDeniedError("Invalid WHOIS referral") from exc
                return None
        return host_part
    return None


def build_ping_argv(address: str) -> list[str]:
    return ["/usr/bin/ping", "-n", "-c", "4", "-W", "2", "--", address]


def build_nmap_argv(
    address: str,
    ports: Sequence[int] | None = None,
    *,
    scan_type: str = "connect",
    service_detection: bool = False,
    os_detection: bool = False,
    timing: str = "T3",
    reason: bool = False,
    skip_discovery: bool = True,
    top_ports: int | None = None,
) -> list[str]:
    v6 = ["-6"] if ":" in address else []
    scan_flag = {"connect": "-sT", "syn": "-sS", "udp": "-sU", "ping": "-sn"}[scan_type]
    port_args = (["-p", ",".join(str(p) for p in sorted(ports))] if ports is not None
                 else ["--top-ports", str(top_ports)] if top_ports is not None else [])
    return [
        "/usr/bin/nmap", *v6, *(["--privileged"] if scan_type in ("syn", "udp") or os_detection else []), "-n", *(["-Pn"] if skip_discovery and scan_type != "ping" else []),
        scan_flag, *(["-sV", "--datadir", "/etc/netrecon/nmap-empty"] if service_detection else []),
        *(["-O", "--osscan-limit"] if os_detection else []),
        *([f"-{timing}"] if timing != "T3" else []), *(["--reason"] if reason else []),
        "--max-retries", "1", "--host-timeout", "25s", *port_args, "--", address,
    ]


def build_dig_argv(
    name: str,
    record_type: str,
    server: str | None = None,
) -> list[str]:
    server_arg = [f"@{server}"] if server is not None else []
    return [
        "/usr/bin/dig",
        *server_arg,
        "+time=2",
        "+tries=1",
        "+noall",
        "+answer",
        "-c",
        "IN",
        "-t",
        record_type,
        "-q",
        name,
    ]


def build_whois_argv(domain: str, whois_server: str | None = None) -> list[str]:
    # Marco d'Itri's whois (Fedora/Debian/Ubuntu) uses -H to hide legal
    # disclaimers and disables automatic referral chasing whenever -h <server>
    # is supplied. execute_tool ALWAYS passes a validated pinned IP via -h and
    # chases referrals only manually in Python after resolve_and_pin_target.
    return [
        "/usr/bin/whois",
        "-H",
        "--no-recursion",
        *(["-h", whois_server] if whois_server else []),
        "--",
        domain,
    ]


def build_tracepath_argv(address: str) -> list[str]:
    return ["/usr/bin/tracepath", "-n", "-m", "12", "--", address]


def _extract_audit_target(tool_name: str, args: dict[str, Any]) -> str | None:
    if tool_name in ("ping", "nmap_scan", "tracepath"):
        return str(args["target"])
    if tool_name == "dig_lookup":
        return str(args["name"])
    if tool_name == "whois_lookup":
        return str(args["domain"])
    if tool_name == "http_check":
        return sanitize_url_for_audit(str(args["url"]))
    return None


async def execute_tool(
    tool_name: str,
    arguments: Any,
    config: Config,
    limiter: ConcurrencyLimiter,
    *,
    runner: Any = run_command,
    resolver: Any = None,
    dig_server: str | None = None,
    resolv_conf_path: str | None = None,
) -> dict[str, Any]:
    started = time.monotonic()
    safe_tool = tool_name if tool_name in TOOL_NAMES else "unknown"
    result: dict[str, Any] = {
        "ok": False,
        "tool": safe_tool,
        "exit_code": None,
        "stdout": "",
        "stderr": "",
        "truncated": False,
        "untrusted_output": True,
        "error": None,
    }
    if tool_name == "http_check":
        result["data"] = {
            "status_code": None,
            "headers": [],
            "final_url": None,
            "elapsed_ms": 0,
            "redirects_followed": 0,
            "tls": None,
        }
    audit_target: str | None = None
    audit_info: dict[str, Any] = {"resolved_ip": None}
    audit_decision: str | None = None
    cancelled = False
    try:
        args = validate_tool_input(tool_name, arguments)
        audit_target = _extract_audit_target(tool_name, args)
        async with limiter.acquire(tool_name):
            timeout_s, max_stdout_bytes, max_stderr_bytes = TOOL_LIMITS[tool_name]
            if tool_name == "http_check":
                cancel_event = threading.Event()
                task = asyncio.create_task(
                    asyncio.to_thread(
                        run_http_check,
                        **args,
                        allowed_cidrs=config.allowed_cidrs,
                        resolver=resolver,
                        _audit_info=audit_info,
                        _cancel_event=cancel_event,
                    )
                )
                try:
                    result = await asyncio.shield(task)
                except asyncio.CancelledError:
                    cancel_event.set()
                    await task
                    raise
            else:
                result = await _execute_command_tool(
                    tool_name,
                    args,
                    config,
                    runner,
                    resolver,
                    timeout_s,
                    max_stdout_bytes,
                    max_stderr_bytes,
                    result,
                    audit_info=audit_info,
                    dig_server=dig_server,
                    resolv_conf_path=resolv_conf_path,
                )
    except asyncio.CancelledError:
        cancelled = True
        duration_ms = (time.monotonic() - started) * 1000.0
        emit_audit_event(
            tool=safe_tool,
            target=audit_info.get("target", audit_target),
            resolved_ip=audit_info.get("resolved_ip"),
            decision="error",
            duration_ms=duration_ms,
            extra_error_code="CANCELLED",
        )
        raise
    except InputValidationError:
        result["error"] = {"code": "INVALID_INPUT", "message": "Invalid tool input"}
    except (TargetValidationError, TargetDeniedError, TargetResolutionError) as exc:
        audit_decision = "error" if isinstance(exc, TargetResolutionError) else "deny"
        result["error"] = {
            "code": "TARGET_DENIED", "message": "Target is not permitted or could not be resolved"
        }
    except BusyError:
        result["error"] = {"code": "BUSY", "message": "Server busy"}
    except CommandTimeoutError:
        result["error"] = {"code": "TIMEOUT", "message": "Command timed out"}
    except OSError:
        result["error"] = {"code": "TOOL_FAILED", "message": "Command unavailable"}
    except Exception:
        logger.debug("tool dispatch: unexpected error", exc_info=True)
        result["error"] = {"code": "INTERNAL_ERROR", "message": "Internal error"}

    if not cancelled:
        duration_ms = (time.monotonic() - started) * 1000.0
        error_code = result["error"]["code"] if result["error"] else None
        if result["ok"]:
            decision = "allow"
        elif audit_decision or audit_info.get("decision"):
            decision = audit_decision or audit_info["decision"]
        else:
            decision = "error"
        emit_audit_event(
            tool=safe_tool,
            target=audit_info.get("target", audit_target),
            resolved_ip=audit_info.get("resolved_ip"),
            decision=decision,
            duration_ms=duration_ms,
            extra_error_code=error_code,
        )
    return result


async def _execute_whois_tool(
    domain: str,
    config: Config,
    runner: Any,
    resolver: Any,
    timeout_s: float,
    max_stdout_bytes: int,
    max_stderr_bytes: int,
    result: dict[str, Any],
    audit_info: dict[str, Any],
) -> dict[str, Any]:
    deadline = asyncio.get_running_loop().time() + timeout_s
    current_host = select_initial_whois_server(domain, config.whois_server)
    seen_servers: set[str] = set()
    command = None

    for hop in range(_WHOIS_MAX_HOPS):
        remaining = deadline - asyncio.get_running_loop().time()
        if remaining <= 0.1:
            raise CommandTimeoutError("Command timed out")

        try:
            pinned = await _resolve_with_timeout(
                current_host, (), resolver, remaining,
                extra_policy=check_ip_public_referral if hop > 0 else None,
            )
        except (TargetValidationError, TargetResolutionError):
            if hop > 0 and command is not None:
                break
            raise

        pinned_ip = pinned.pinned_ip
        audit_info["resolved_ip"] = pinned_ip
        seen_servers.add(current_host.lower())
        seen_servers.add(pinned_ip.lower())

        remaining = deadline - asyncio.get_running_loop().time()
        if remaining <= 0.1:
            raise CommandTimeoutError("Command timed out")

        argv = build_whois_argv(domain, pinned_ip)
        command = await runner(
            argv,
            timeout_s=remaining,
            max_stdout_bytes=max_stdout_bytes,
            max_stderr_bytes=max_stderr_bytes,
        )
        if command.exit_code != 0:
            break

        if hop + 1 >= _WHOIS_MAX_HOPS:
            break

        referral_host = extract_whois_referral(command.stdout)
        if referral_host is None or referral_host.lower() in seen_servers:
            break
        current_host = referral_host

    if command is None:
        raise CommandTimeoutError("Command timed out")

    result.update(
        exit_code=command.exit_code,
        stdout=command.stdout,
        stderr=command.stderr,
        truncated=command.truncated,
    )
    if command.exit_code == 0:
        result["ok"] = True
    else:
        result["error"] = {"code": "TOOL_FAILED", "message": "Command failed"}
    return result


async def _execute_command_tool(
    tool_name: str,
    args: dict[str, Any],
    config: Config,
    runner: Any,
    resolver: Any,
    timeout_s: float,
    max_stdout_bytes: int,
    max_stderr_bytes: int,
    result: dict[str, Any],
    *,
    audit_info: dict[str, Any],
    dig_server: str | None = None,
    resolv_conf_path: str | None = None,
) -> dict[str, Any]:
    if tool_name == "whois_lookup":
        domain = validate_hostname(args["domain"], require_domain=True)
        return await _execute_whois_tool(
            domain,
            config,
            runner,
            resolver,
            timeout_s,
            max_stdout_bytes,
            max_stderr_bytes,
            result,
            audit_info,
        )

    resolution_started = asyncio.get_running_loop().time()
    if tool_name in ("ping", "tracepath"):
        pinned = await _resolve_with_timeout(
            args["target"], config.allowed_cidrs, resolver, timeout_s
        )
        address = pinned.pinned_ip
        audit_info["resolved_ip"] = address
        if tool_name == "ping":
            argv = build_ping_argv(address)
        else:
            argv = build_tracepath_argv(address)
    elif tool_name == "nmap_scan":
        raw_target = args["target"]
        if "/" in raw_target:
            target_arg = validate_cidr_target(raw_target, config.allowed_cidrs)
        else:
            pinned = await _resolve_with_timeout(
                raw_target, config.allowed_cidrs, resolver, timeout_s
            )
            target_arg = pinned.pinned_ip
        audit_info["resolved_ip"] = target_arg
        argv = build_nmap_argv(
            target_arg, args.get("ports"), **{
                key: args[key] for key in ("scan_type", "service_detection", "os_detection",
                                            "timing", "reason", "skip_discovery", "top_ports")
                if key in args
            }
        )
    elif tool_name == "dig_lookup":
        query_name = validate_hostname(args["name"], allow_underscores=True)
        explicit_server = dig_server if dig_server is not None else args.get("server")
        if explicit_server is not None:
            candidate = explicit_server.removeprefix("@") if dig_server is not None else explicit_server
            if not candidate:
                raise TargetValidationError("Invalid DNS server")
            pinned_ns = await _resolve_with_timeout(
                candidate, config.allowed_cidrs, resolver, timeout_s
            )
            pinned_server_ip = pinned_ns.pinned_ip
        else:
            pinned_server_ip = resolve_dig_server(
                server=None,
                allowed_cidrs=(),
                resolver=resolver,
                resolv_conf_path=resolv_conf_path,
            )
        audit_info["resolved_ip"] = pinned_server_ip
        argv = build_dig_argv(query_name, args["type"], server=pinned_server_ip)
    else:
        raise InputValidationError("Invalid tool input")

    timeout_s -= asyncio.get_running_loop().time() - resolution_started
    if timeout_s <= 0.1:
        raise CommandTimeoutError("Command timed out")

    command = await runner(
        argv,
        timeout_s=timeout_s,
        max_stdout_bytes=max_stdout_bytes,
        max_stderr_bytes=max_stderr_bytes,
    )
    result.update(
        exit_code=command.exit_code,
        stdout=command.stdout,
        stderr=command.stderr,
        truncated=command.truncated,
    )
    if command.exit_code == 0:
        result["ok"] = True
    elif tool_name == "ping" and any(
        x in (command.stdout + command.stderr).lower()
        for x in ("operation not permitted", "cap_net_raw")
    ):
        result["error"] = {
            "code": "CAPABILITY_UNAVAILABLE",
            "message": (
                "ICMP ping failed due to missing socket permissions; run the container with "
                "--cap-drop=ALL --cap-add=NET_RAW (bridge networking) to enable ICMP ping."
            ),
        }
    elif tool_name == "nmap_scan" and any(
        x in (command.stdout + command.stderr).lower()
        for x in ("requires root privileges", "operation not permitted", "cap_net_raw")
    ):
        result["error"] = {
            "code": "CAPABILITY_UNAVAILABLE",
            "message": "Nmap requires additional privileges; run with --cap-add=NET_RAW.",
        }
    else:
        result["error"] = {"code": "TOOL_FAILED", "message": "Command failed"}

    return result
