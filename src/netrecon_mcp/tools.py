"""Fixed command construction and tool dispatch."""
import asyncio
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from typing import Any

from .config import Config
from .http_check import run_http_check
from .runner import BusyError, CommandTimeoutError, ConcurrencyLimiter, run_command
from .sanitize import log_event
from .schemas import TOOL_NAMES, InputValidationError, validate_tool_input
from .targets import (TargetDeniedError, TargetResolutionError, TargetValidationError,
                      check_ip_allowed, resolve_and_pin_target, validate_hostname,
                      validate_ip_literal)


TOOL_LIMITS: dict[str, tuple[float, int, int]] = {
    "http_check": (20.0, 0, 0),
    "ping": (12.0, 16384, 8192),
    "nmap_scan": (30.0, 65536, 8192),
    "dig_lookup": (8.0, 32768, 8192),
    "whois_lookup": (15.0, 65536, 8192),
    "tracepath": (30.0, 32768, 8192),
}

_DNS_EXECUTOR = ThreadPoolExecutor(max_workers=4, thread_name_prefix="netrecon-dns")


async def _resolve_with_timeout(target: str, allowed_cidrs: Any, resolver: Any,
                                timeout_s: float) -> str:
    try:
        ip = validate_ip_literal(target)
    except TargetValidationError:
        validate_hostname(target)
    else:
        check_ip_allowed(ip, allowed_cidrs)
        return str(ip)
    loop = asyncio.get_running_loop()
    try:
        return await asyncio.wait_for(
            loop.run_in_executor(_DNS_EXECUTOR, partial(resolve_and_pin_target, target,
                                                        allowed_cidrs, resolver)),
            timeout=min(5.0, timeout_s))
    except asyncio.TimeoutError as exc:
        raise CommandTimeoutError("Resolution timed out") from exc


def build_ping_argv(address: str) -> list[str]:
    return ["/usr/bin/ping", "-n", "-c", "4", "-W", "2", "--", address]


def build_nmap_argv(address: str, ports: Sequence[int]) -> list[str]:
    v6 = ["-6"] if ":" in address else []
    return [
        "/usr/bin/nmap",
        *v6,
        "-n",
        "-Pn",
        "-sT",
        "--max-retries",
        "1",
        "--host-timeout",
        "25s",
        "-p",
        ",".join(str(p) for p in sorted(ports)),
        "--",
        address,
    ]


def build_dig_argv(name: str, record_type: str) -> list[str]:
    return ["/usr/bin/dig", "+time=2", "+tries=1", "+noall", "+answer", "-c", "IN", "-t", record_type, "-q", name]


def build_whois_argv(domain: str, whois_server: str | None = None) -> list[str]:
    return [
        "/usr/bin/whois",
        "--no-recursion",
        *(["-h", whois_server] if whois_server else []),
        domain,
    ]


def build_tracepath_argv(address: str) -> list[str]:
    return ["/usr/bin/tracepath", "-n", "-m", "12", "--", address]


async def execute_tool(tool_name: str, arguments: Any, config: Config,
                       limiter: ConcurrencyLimiter, *, runner: Any = run_command,
                       resolver: Any = None) -> dict[str, Any]:
    safe_tool = tool_name if tool_name in TOOL_NAMES else "unknown"
    result: dict[str, Any] = {"ok": False, "tool": safe_tool, "exit_code": None,
                              "stdout": "", "stderr": "", "truncated": False,
                              "untrusted_output": True, "error": None}
    if tool_name == "http_check":
        result["data"] = {"status_code": None, "headers": [], "final_url": None,
                          "elapsed_ms": 0, "redirects_followed": 0, "tls": None}
    try:
        args = validate_tool_input(tool_name, arguments)
        async with limiter.acquire(tool_name):
            timeout_s, max_stdout_bytes, max_stderr_bytes = TOOL_LIMITS[tool_name]
            if tool_name == "http_check":
                task = asyncio.create_task(asyncio.to_thread(
                    run_http_check, **args, allowed_cidrs=config.allowed_cidrs, resolver=resolver))
                try:
                    result = await asyncio.shield(task)
                except asyncio.CancelledError:
                    await task
                    raise
            else:
                result = await _execute_command_tool(tool_name, args, config, runner, resolver,
                                                     timeout_s, max_stdout_bytes, max_stderr_bytes, result)

    except (InputValidationError, TargetValidationError):
        result["error"] = {"code": "INVALID_INPUT", "message": "Invalid tool input"}
    except TargetDeniedError:
        result["error"] = {"code": "TARGET_DENIED", "message": "Target denied"}
    except TargetResolutionError:
        result["error"] = {"code": "RESOLUTION_FAILED", "message": "Target resolution failed"}
    except BusyError:
        result["error"] = {"code": "BUSY", "message": "Server busy"}
    except CommandTimeoutError:
        result["error"] = {"code": "TIMEOUT", "message": "Command timed out"}
    except OSError:
        result["error"] = {"code": "TOOL_FAILED", "message": "Command unavailable"}
    except Exception:
        result["error"] = {"code": "INTERNAL_ERROR", "message": "Internal error"}
    error_code = result["error"]["code"] if result["error"] else ""
    if result["ok"]:
        log_event("tool_executed", tool=safe_tool, ok=True,
                  exit_code=result["exit_code"], truncated=result["truncated"])
    elif error_code == "TARGET_DENIED":
        log_event("tool_denied", tool=safe_tool, ok=False, error_code=error_code,
                  exit_code=result["exit_code"], truncated=result["truncated"])
    else:
        log_event("tool_failed", tool=safe_tool, ok=False, error_code=error_code,
                  exit_code=result["exit_code"], truncated=result["truncated"])
    return result


async def _execute_command_tool(tool_name: str, args: dict[str, Any], config: Config,
                                runner: Any, resolver: Any, timeout_s: float,
                                max_stdout_bytes: int, max_stderr_bytes: int,
                                result: dict[str, Any]) -> dict[str, Any]:
    resolution_started = asyncio.get_running_loop().time()
    if tool_name in ("ping", "nmap_scan", "tracepath"):
        address = await _resolve_with_timeout(args["target"], config.allowed_cidrs,
                                              resolver, timeout_s)
        if tool_name == "ping":
            argv = build_ping_argv(address)
        elif tool_name == "nmap_scan":
            argv = build_nmap_argv(address, args["ports"])
        else:
            argv = build_tracepath_argv(address)
    elif tool_name == "dig_lookup":
        argv = build_dig_argv(validate_hostname(args["name"], allow_underscores=True), args["type"])
    else:
        domain = validate_hostname(args["domain"], require_domain=True)
        whois_server = None
        if config.whois_server is not None:
            whois_server = await _resolve_with_timeout(config.whois_server,
                                                       config.allowed_cidrs, resolver,
                                                       timeout_s)
        argv = build_whois_argv(domain, whois_server)
    timeout_s -= asyncio.get_running_loop().time() - resolution_started
    if timeout_s <= 0.1:
        raise CommandTimeoutError("Command timed out")
    command = await runner(argv, timeout_s=timeout_s, max_stdout_bytes=max_stdout_bytes,
                           max_stderr_bytes=max_stderr_bytes)
    result.update(exit_code=command.exit_code, stdout=command.stdout,
                  stderr=command.stderr, truncated=command.truncated)
    if command.exit_code == 0:
        result["ok"] = True
    elif tool_name == "ping" and any(x in (command.stdout + command.stderr).lower()
                                     for x in ("operation not permitted", "cap_net_raw")):
        result["error"] = {"code": "CAPABILITY_UNAVAILABLE", "message": "ICMP ping failed due to missing socket permissions (--cap-drop=ALL); run under the Network=host profile with --cap-drop=ALL and host net.ipv4.ping_group_range to enable unprivileged ICMP ping."}
    else:
        result["error"] = {"code": "TOOL_FAILED", "message": "Command failed"}

    return result
