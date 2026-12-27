"""Schema validation, command/flag injection defense, argv templates, and ping capability tests (V-01..V-04, V-37)."""

from __future__ import annotations

import asyncio
import json
import os
import threading
import time
from typing import Any

import pytest

from netrecon_mcp.config import load_config
from netrecon_mcp.runner import CommandResult, CommandTimeoutError, ConcurrencyLimiter
from netrecon_mcp.schemas import (
    DIG_RECORD_TYPES,
    ERROR_CODES,
    HTTP_CHECK_OUTPUT_SCHEMA,
    TOOL_INPUT_SCHEMAS,
    TOOL_NAMES,
    TOOL_OUTPUT_SCHEMA,
    InputValidationError,
    validate_tool_input,
)
from netrecon_mcp.tools import (
    build_dig_argv,
    build_nmap_argv,
    build_ping_argv,
    build_tracepath_argv,
    build_whois_argv,
    execute_tool,
)


def _target_key(tool_name: str) -> str:
    props = TOOL_INPUT_SCHEMAS[tool_name]["properties"]
    for key, spec in props.items():
        if spec.get("type") == "string" and "enum" not in spec:
            return key
    raise AssertionError(f"No string target field found for {tool_name}: {props}")


def _dig_type_key() -> str:
    props = TOOL_INPUT_SCHEMAS["dig_lookup"]["properties"]
    for key, spec in props.items():
        if "enum" in spec:
            return key
    raise AssertionError(f"No enum record type field found in dig_lookup: {props}")


def _valid_args(tool_name: str, target_value: str | None = None) -> dict[str, Any]:
    tkey = _target_key(tool_name)
    if tool_name == "ping":
        return {tkey: target_value if target_value is not None else "93.184.216.34"}
    if tool_name == "nmap_scan":
        return {
            tkey: target_value if target_value is not None else "93.184.216.34",
            "ports": [80, 443],
        }
    if tool_name == "dig_lookup":
        return {
            tkey: target_value if target_value is not None else "example.com",
            _dig_type_key(): "A",
        }
    if tool_name == "whois_lookup":
        return {tkey: target_value if target_value is not None else "example.com"}
    if tool_name == "tracepath":
        return {tkey: target_value if target_value is not None else "93.184.216.34"}
    if tool_name == "http_check":
        return {
            tkey: target_value if target_value is not None else "https://example.com/",
            "method": "GET",
        }
    raise AssertionError(f"Unexpected tool: {tool_name}")


def test_schema_constants_and_strict_bounds() -> None:
    assert TOOL_NAMES == (
        "ping",
        "nmap_scan",
        "dig_lookup",
        "whois_lookup",
        "tracepath",
        "http_check",
    )
    assert ERROR_CODES == (
        "INVALID_INPUT",
        "TARGET_DENIED",
        "RESOLUTION_FAILED",
        "CAPABILITY_UNAVAILABLE",
        "BUSY",
        "TIMEOUT",
        "TOOL_FAILED",
        "INTERNAL_ERROR",
    )
    assert DIG_RECORD_TYPES == (
        "A",
        "AAAA",
        "CNAME",
        "MX",
        "NS",
        "PTR",
        "SOA",
        "TXT",
        "CAA",
        "SRV",
    )
    assert set(TOOL_INPUT_SCHEMAS.keys()) == set(TOOL_NAMES)

    for tool_name, schema in TOOL_INPUT_SCHEMAS.items():
        assert schema.get("type") == "object"
        assert schema.get("additionalProperties") is False
        tkey = _target_key(tool_name)
        tprop = schema["properties"][tkey]
        assert tprop["minLength"] == 1
        expected_max_len = 2048 if tool_name == "http_check" else 253
        assert tprop["maxLength"] == expected_max_len

    http_props = TOOL_INPUT_SCHEMAS["http_check"]["properties"]
    assert http_props["method"]["enum"] == ["GET", "HEAD"]
    assert http_props["timeout_s"] == {
        "type": "integer",
        "minimum": 1,
        "maximum": 20,
        "default": 10,
    }
    assert http_props["max_redirects"] == {
        "type": "integer",
        "minimum": 0,
        "maximum": 3,
        "default": 0,
    }

    ports_prop = TOOL_INPUT_SCHEMAS["nmap_scan"]["properties"]["ports"]
    assert ports_prop["type"] == "array"
    assert ports_prop["minItems"] == 1
    assert ports_prop["maxItems"] == 20
    assert ports_prop["uniqueItems"] is True
    assert ports_prop["items"]["type"] == "integer"
    assert ports_prop["items"]["minimum"] == 1
    assert ports_prop["items"]["maximum"] == 65535

    dig_type_prop = TOOL_INPUT_SCHEMAS["dig_lookup"]["properties"][_dig_type_key()]
    assert tuple(dig_type_prop["enum"]) == DIG_RECORD_TYPES

    expected_output_fields = {
        "ok",
        "tool",
        "exit_code",
        "stdout",
        "stderr",
        "truncated",
        "untrusted_output",
        "error",
    }
    assert expected_output_fields.issubset(set(TOOL_OUTPUT_SCHEMA["properties"].keys()))
    assert (expected_output_fields | {"data"}).issubset(
        set(HTTP_CHECK_OUTPUT_SCHEMA["properties"].keys())
    )


@pytest.mark.parametrize("tool_name", TOOL_NAMES)
def test_validate_tool_input_rejects_extra_properties_and_bad_shapes(
    tool_name: str,
) -> None:
    with pytest.raises(InputValidationError):
        validate_tool_input("nonexistent_tool", {})

    for bad_shape in (None, [], "string", 42, True):
        with pytest.raises(InputValidationError):
            validate_tool_input(tool_name, bad_shape)

    with pytest.raises(InputValidationError):
        validate_tool_input(tool_name, {})

    args_with_extra = _valid_args(tool_name)
    args_with_extra["unexpected_field"] = "injected"
    with pytest.raises(InputValidationError):
        validate_tool_input(tool_name, args_with_extra)

    tkey = _target_key(tool_name)
    max_len = TOOL_INPUT_SCHEMAS[tool_name]["properties"][tkey]["maxLength"]
    for bad_len in ("", "a" * (max_len + 1)):
        bad_args = _valid_args(tool_name, bad_len)
        with pytest.raises(InputValidationError):
            validate_tool_input(tool_name, bad_args)

    non_str_args = _valid_args(tool_name)
    non_str_args[tkey] = 12345
    with pytest.raises(InputValidationError):
        validate_tool_input(tool_name, non_str_args)


@pytest.mark.parametrize(
    "bad_ports",
    [
        [],
        [True],
        [False],
        [80, True],
        [0],
        [-1],
        [65536],
        [80, 443, 80],
        list(range(1, 22)),
        ["80"],
        [80.0],
        "80,443",
    ],
)
def test_validate_nmap_ports_rejects_invalid_values(bad_ports: Any) -> None:
    args = _valid_args("nmap_scan")
    args["ports"] = bad_ports
    with pytest.raises(InputValidationError):
        validate_tool_input("nmap_scan", args)


def test_validate_nmap_ports_accepts_20_unique_ports() -> None:
    args = _valid_args("nmap_scan")
    args["ports"] = list(range(1, 21))
    validated = validate_tool_input("nmap_scan", args)
    assert validated["ports"] == list(range(1, 21))


@pytest.mark.parametrize("bad_rr", ["AXFR", "IXFR", "ANY", "a", "", "HINFO", 1])
def test_validate_dig_rejects_disallowed_record_types(bad_rr: Any) -> None:
    args = _valid_args("dig_lookup")
    args[_dig_type_key()] = bad_rr
    with pytest.raises(InputValidationError):
        validate_tool_input("dig_lookup", args)


@pytest.mark.parametrize("rr", DIG_RECORD_TYPES)
def test_validate_dig_accepts_all_allowlisted_record_types(rr: str) -> None:
    args = _valid_args("dig_lookup")
    args[_dig_type_key()] = rr
    validated = validate_tool_input("dig_lookup", args)
    assert validated[_dig_type_key()] == rr


INJECTION_PAYLOADS = [
    "example.com; id",
    "example.com && whoami",
    "example.com | cat /etc/passwd",
    "$(id)",
    "`id`",
    "example.com\nid",
    "93.184.216.34;id",
    "example.com > /tmp/out",
    "example.com\x00.evil",
]

FLAG_INJECTION_PAYLOADS = [
    "-c",
    "--help",
    "-h",
    "+trace",
    "@1.1.1.1",
    "-oN=/tmp/pwn",
    "--script=vuln",
    "-6",
    "--",
]


@pytest.mark.parametrize("tool_name", TOOL_NAMES)
@pytest.mark.parametrize("payload", INJECTION_PAYLOADS + FLAG_INJECTION_PAYLOADS)
def test_execute_tool_rejects_command_and_flag_injection(
    tool_name: str, payload: str
) -> None:
    """V-01, V-02: Command and flag injection payloads are denied and never execute."""
    cfg = load_config({})
    limiter = ConcurrencyLimiter()
    runner_called = False

    async def spy_runner(*args: Any, **kwargs: Any) -> CommandResult:
        nonlocal runner_called
        runner_called = True
        return CommandResult(exit_code=0, stdout="", stderr="", truncated=False)

    def spy_resolver(host: str) -> list[str]:
        return ["93.184.216.34"]

    res = asyncio.run(
        execute_tool(
            tool_name,
            _valid_args(tool_name, payload),
            cfg,
            limiter,
            runner=spy_runner,
            resolver=spy_resolver,
        )
    )
    assert runner_called is False
    assert res["ok"] is False
    assert res["tool"] == tool_name
    assert res["untrusted_output"] is True
    assert res["error"] is not None
    assert res["error"]["code"] == "TARGET_DENIED"


def test_fixed_argv_templates() -> None:
    """V-03: Verify fixed argv templates use absolute binaries and safe bounded flags."""
    ping_v4 = build_ping_argv("93.184.216.34")
    assert os.path.isabs(ping_v4[0]) and os.path.basename(ping_v4[0]) == "ping"
    assert "-n" in ping_v4
    assert "-c" in ping_v4
    assert ping_v4[-1] == "93.184.216.34"
    assert not any(tok in ("sh", "bash", "-c;") for tok in ping_v4)

    ping_v6 = build_ping_argv("2606:2800:220:1:248:1893:25c8:1946")
    assert ping_v6[-1] == "2606:2800:220:1:248:1893:25c8:1946"

    nmap_v4 = build_nmap_argv("93.184.216.34", [80, 443])
    assert os.path.isabs(nmap_v4[0]) and os.path.basename(nmap_v4[0]) == "nmap"
    assert "-sT" in nmap_v4
    assert "-Pn" in nmap_v4
    assert "-n" in nmap_v4
    assert "80,443" in nmap_v4 or "-p80,443" in nmap_v4
    assert nmap_v4[-1] == "93.184.216.34"
    forbidden_nmap = {
        "-sS",
        "-sU",
        "-sC",
        "-sV",
        "-A",
        "-O",
        "--script",
        "-oN",
        "-oX",
        "-oG",
        "-oA",
        "-iL",
    }
    assert forbidden_nmap.isdisjoint(set(nmap_v4))
    assert "--privileged" not in nmap_v4
    assert "--datadir" not in nmap_v4

    for scan_type in ("syn", "udp"):
        argv = build_nmap_argv("93.184.216.34", [80], scan_type=scan_type)
        assert argv[1] == "--privileged"

    os_argv = build_nmap_argv("2606:2800:220:1:248:1893:25c8:1946", [443], os_detection=True)
    assert os_argv[1:3] == ["-6", "--privileged"]

    service_argv = build_nmap_argv("93.184.216.34", [80], service_detection=True)
    assert service_argv[service_argv.index("--datadir"):][:2] == [
        "--datadir", "/etc/netrecon/nmap-empty"
    ]

    nmap_v6 = build_nmap_argv("2606:2800:220:1:248:1893:25c8:1946", [443])
    assert "-6" in nmap_v6
    assert nmap_v6[-1] == "2606:2800:220:1:248:1893:25c8:1946"

    dig_argv = build_dig_argv("example.com", "MX")
    assert os.path.isabs(dig_argv[0]) and os.path.basename(dig_argv[0]) == "dig"
    assert dig_argv[-6:] == ["-c", "IN", "-t", "MX", "-q", "example.com"]
    assert not any(arg.startswith("@") for arg in dig_argv)
    assert "-f" not in dig_argv

    whois_default = build_whois_argv("example.com")
    assert os.path.isabs(whois_default[0]) and os.path.basename(whois_default[0]) == "whois"
    assert whois_default[-1] == "example.com"
    assert "-h" not in whois_default

    whois_custom = build_whois_argv("example.com", "whois.iana.org")
    assert "-h" in whois_custom
    assert "whois.iana.org" in whois_custom
    assert whois_custom[-1] == "example.com"

    trace_argv = build_tracepath_argv("93.184.216.34")
    assert os.path.isabs(trace_argv[0]) and os.path.basename(trace_argv[0]) == "tracepath"
    assert "-n" in trace_argv
    assert "-m" in trace_argv
    assert trace_argv[trace_argv.index("-m") + 1] == "12"
    assert trace_argv[-1] == "93.184.216.34"


def test_ping_capability_unavailable_detection_vs_success() -> None:
    """V-37: Detect missing CAP_NET_RAW cleanly without crashing, and succeed when permitted."""
    cfg = load_config({})
    limiter = ConcurrencyLimiter()

    async def cap_denied_runner(*args: Any, **kwargs: Any) -> CommandResult:
        return CommandResult(
            exit_code=2,
            stdout="",
            stderr=(
                "ping: socktype: SOCK_RAW\n"
                "ping: socket: Operation not permitted\n"
                "ping: => missing cap_net_raw+p capability or setuid?\n"
            ),
            truncated=False,
        )

    denied = asyncio.run(
        execute_tool(
            "ping",
            _valid_args("ping", "93.184.216.34"),
            cfg,
            limiter,
            runner=cap_denied_runner,
        )
    )
    assert denied["ok"] is False
    assert denied["tool"] == "ping"
    assert denied["untrusted_output"] is True
    assert denied["error"] is not None
    assert denied["error"]["code"] == "CAPABILITY_UNAVAILABLE"
    assert "--cap-add=NET_RAW" in denied["error"]["message"]
    assert "--cap-drop=ALL" in denied["error"]["message"]

    async def ok_runner(*args: Any, **kwargs: Any) -> CommandResult:
        return CommandResult(
            exit_code=0,
            stdout="3 packets transmitted, 3 received, 0% packet loss\n",
            stderr="",
            truncated=False,
        )

    ok_res = asyncio.run(
        execute_tool(
            "ping",
            _valid_args("ping", "93.184.216.34"),
            cfg,
            limiter,
            runner=ok_runner,
        )
    )
    assert ok_res["ok"] is True
    assert ok_res["tool"] == "ping"
    assert ok_res["exit_code"] == 0
    assert ok_res["error"] is None
    assert ok_res["untrusted_output"] is True
    assert "3 received" in ok_res["stdout"]


def test_execute_tool_maps_timeout_and_busy_errors() -> None:
    """V-04: Tool execution errors map to closed structured error codes."""
    cfg = load_config({})
    limiter = ConcurrencyLimiter(max_total=2, max_per_tool=1)

    async def timeout_runner(*args: Any, **kwargs: Any) -> CommandResult:
        raise CommandTimeoutError("command timed out")

    timed_out = asyncio.run(
        execute_tool(
            "dig_lookup",
            _valid_args("dig_lookup"),
            cfg,
            limiter,
            runner=timeout_runner,
            dig_server="1.1.1.1",
        )
    )
    assert timed_out["ok"] is False
    assert timed_out["error"]["code"] == "TIMEOUT"
    assert timed_out["untrusted_output"] is True

    async def run_busy_case() -> dict[str, Any]:
        async with limiter.acquire("dig_lookup"):
            return await execute_tool(
                "dig_lookup",
                _valid_args("dig_lookup"),
                cfg,
                limiter,
                runner=timeout_runner,
                dig_server="1.1.1.1",
            )

    busy_res = asyncio.run(run_busy_case())
    assert busy_res["ok"] is False
    assert busy_res["error"]["code"] == "BUSY"
    assert busy_res["untrusted_output"] is True


@pytest.mark.parametrize("tricky_name", ["axfr", "ch", "any", "hs", "ixfr"])
def test_build_dig_argv_disambiguates_class_type_and_query_name(tricky_name: str) -> None:
    """H-02: Explicit -c IN -t <type> -q <name> prevents dig positional arg confusion."""
    argv = build_dig_argv(tricky_name, "A")
    assert argv == [
        "/usr/bin/dig",
        "+time=2",
        "+tries=1",
        "+noall",
        "+answer",
        "-c",
        "IN",
        "-t",
        "A",
        "-q",
        tricky_name,
    ]


def test_execute_tool_logs_security_events_without_raw_output(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """M-02: execute_tool emits security events with safe metadata only."""
    cfg = load_config({})
    limiter = ConcurrencyLimiter()
    sample_stdout = "tool stdout line"
    sample_stderr = "tool stderr line"

    async def ok_runner(*args: Any, **kwargs: Any) -> CommandResult:
        return CommandResult(exit_code=0, stdout=sample_stdout, stderr=sample_stderr, truncated=False)

    asyncio.run(
        execute_tool(
            "dig_lookup",
            _valid_args("dig_lookup"),
            cfg,
            limiter,
            runner=ok_runner,
            dig_server="1.1.1.1",
        )
    )
    asyncio.run(
        execute_tool("ping", _valid_args("ping", "127.0.0.1"), cfg, limiter, runner=ok_runner)
    )
    asyncio.run(
        execute_tool("ping", _valid_args("ping", ";id"), cfg, limiter, runner=ok_runner)
    )

    captured = capsys.readouterr()
    assert captured.out == ""
    assert sample_stdout not in captured.err
    assert sample_stderr not in captured.err
    events = [json.loads(line) for line in captured.err.splitlines() if line.strip()]
    assert [ev["event"] for ev in events] == ["tool_executed", "tool_denied", "tool_denied"]
    assert events[0]["tool"] == "dig_lookup" and events[0]["decision"] == "allow"
    assert events[1]["error_code"] == "TARGET_DENIED"
    assert events[2]["error_code"] == "TARGET_DENIED"


def test_whois_lookup_resolves_and_pins_configured_server() -> None:
    """NR-M1: whois_lookup resolves MCP_WHOIS_SERVER and passes the pinned numeric IP to -h."""
    cfg = load_config({"MCP_WHOIS_SERVER": "whois.iana.org"})
    limiter = ConcurrencyLimiter()
    resolved_hosts: list[str] = []
    captured_argv: list[str] = []

    def pin_resolver(host: str) -> list[str]:
        resolved_hosts.append(host)
        return ["192.0.32.59"]

    async def capture_runner(argv: list[str], **kwargs: Any) -> CommandResult:
        captured_argv.extend(argv)
        return CommandResult(exit_code=0, stdout="domain: EXAMPLE.COM\n", stderr="", truncated=False)

    res = asyncio.run(
        execute_tool(
            "whois_lookup",
            _valid_args("whois_lookup", "example.com"),
            cfg,
            limiter,
            runner=capture_runner,
            resolver=pin_resolver,
        )
    )
    assert res["ok"] is True
    assert resolved_hosts == ["whois.iana.org"]
    assert "-h" in captured_argv
    h_idx = captured_argv.index("-h")
    assert captured_argv[h_idx + 1] == "192.0.32.59"
    assert "whois.iana.org" not in captured_argv


@pytest.mark.parametrize(
    "blocked_answers",
    [
        ["127.0.0.1"],
        ["192.0.32.59", "169.254.169.254"],
    ],
)
def test_whois_lookup_denies_configured_server_resolving_to_blocked_ip(
    blocked_answers: list[str],
) -> None:
    """NR-M1: whois_lookup denies MCP_WHOIS_SERVER when any resolved IP violates SSRF policy."""
    cfg = load_config({"MCP_WHOIS_SERVER": "whois.blocked.example"})
    limiter = ConcurrencyLimiter()
    runner_called = False

    async def spy_runner(*args: Any, **kwargs: Any) -> CommandResult:
        nonlocal runner_called
        runner_called = True
        return CommandResult(exit_code=0, stdout="", stderr="", truncated=False)

    res = asyncio.run(
        execute_tool(
            "whois_lookup",
            _valid_args("whois_lookup", "example.com"),
            cfg,
            limiter,
            runner=spy_runner,
            resolver=lambda _: blocked_answers,
        )
    )
    assert runner_called is False
    assert res["ok"] is False
    assert res["error"] is not None
    assert res["error"]["code"] == "TARGET_DENIED"


def test_execute_tool_slow_dns_resolver_times_out_cleanly() -> None:
    """NR-M2: Slow DNS resolver times out cleanly with TIMEOUT without hanging."""
    cfg = load_config({})
    limiter = ConcurrencyLimiter()
    release_resolver = threading.Event()
    runner_called = False

    def slow_resolver(_host: str) -> list[str]:
        release_resolver.wait(timeout=14.0)
        return ["93.184.216.34"]

    async def spy_runner(*args: Any, **kwargs: Any) -> CommandResult:
        nonlocal runner_called
        runner_called = True
        return CommandResult(exit_code=0, stdout="", stderr="", truncated=False)

    started = time.monotonic()
    try:
        res = asyncio.run(
            execute_tool(
                "ping",
                _valid_args("ping", "slow-dns.example.com"),
                cfg,
                limiter,
                runner=spy_runner,
                resolver=slow_resolver,
            )
        )
    finally:
        release_resolver.set()

    elapsed = time.monotonic() - started
    assert elapsed < 13.0
    assert runner_called is False
    assert res["ok"] is False
    assert res["untrusted_output"] is True
    assert res["error"] is not None
    assert res["error"]["code"] == "TIMEOUT"


def test_literal_ip_ping_completes_immediately_when_dns_executor_saturated() -> None:
    """QA-S4-03: Saturating all 8 _DNS_EXECUTOR workers does not block a literal-IP ping."""
    from netrecon_mcp.tools import _DNS_EXECUTOR

    started_events = [threading.Event() for _ in range(8)]
    release = threading.Event()

    def block_worker(idx: int) -> None:
        started_events[idx].set()
        release.wait(timeout=10.0)

    futures = [_DNS_EXECUTOR.submit(block_worker, i) for i in range(8)]
    try:
        for ev in started_events:
            assert ev.wait(timeout=2.0), "DNS executor worker did not start"

        cfg = load_config({})
        limiter = ConcurrencyLimiter()

        async def fast_runner(argv: list[str], **kwargs: Any) -> CommandResult:
            return CommandResult(exit_code=0, stdout="ok\n", stderr="", truncated=False)

        started = time.monotonic()
        res = asyncio.run(
            execute_tool(
                "ping",
                _valid_args("ping", "93.184.216.34"),
                cfg,
                limiter,
                runner=fast_runner,
            )
        )
        elapsed = time.monotonic() - started
        assert res["ok"] is True
        assert elapsed < 1.0
    finally:
        release.set()
        for fut in futures:
            fut.result(timeout=5.0)


@pytest.mark.parametrize("underscore_name", ["_dmarc.example.com", "_sip._tcp.example.com"])
def test_dig_lookup_accepts_underscore_labels_while_host_probes_reject(
    underscore_name: str,
) -> None:
    """QA-S4-04: dig_lookup accepts underscore DNS labels while ping/nmap_scan/tracepath reject them."""
    cfg = load_config({})
    limiter = ConcurrencyLimiter()
    captured_argv: list[str] = []

    async def spy_runner(argv: list[str], **kwargs: Any) -> CommandResult:
        captured_argv.extend(argv)
        return CommandResult(exit_code=0, stdout="ok\n", stderr="", truncated=False)

    dig_res = asyncio.run(
        execute_tool(
            "dig_lookup",
            _valid_args("dig_lookup", underscore_name),
            cfg,
            limiter,
            runner=spy_runner,
            dig_server="1.1.1.1",
        )
    )
    assert dig_res["ok"] is True
    assert underscore_name in captured_argv

    for host_tool in ("ping", "nmap_scan", "tracepath"):
        captured_argv.clear()
        res = asyncio.run(
            execute_tool(
                host_tool,
                _valid_args(host_tool, underscore_name),
                cfg,
                limiter,
                runner=spy_runner,
                resolver=lambda _: ["93.184.216.34"],
            )
        )
        assert captured_argv == []
        assert res["ok"] is False
        assert res["error"] is not None
        assert res["error"]["code"] == "TARGET_DENIED"


def test_execute_tool_unknown_name_returns_unknown_without_echoing() -> None:
    """QA-S4-08: execute_tool with unknown name sets result['tool'] == 'unknown' and never echoes input."""
    cfg = load_config({})
    limiter = ConcurrencyLimiter()
    res = asyncio.run(execute_tool("evil_tool", {}, cfg, limiter))
    assert res["ok"] is False
    assert res["tool"] == "unknown"
    assert "evil_tool" not in json.dumps(res)
    assert res["untrusted_output"] is True
    assert res["error"] is not None
    assert res["error"]["code"] == "INVALID_INPUT"


def test_execute_tool_unknown_name_logs_unknown_to_stderr(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """QA-C2-L1: execute_tool with unknown tool name emits log_event with tool='unknown' and never logs raw name."""
    cfg = load_config({})
    limiter = ConcurrencyLimiter()
    res = asyncio.run(execute_tool("evil_tool_xyz", {}, cfg, limiter))
    assert res["ok"] is False
    assert res["tool"] == "unknown"
    assert res["error"] is not None
    assert res["error"]["code"] == "INVALID_INPUT"

    captured = capsys.readouterr()
    assert captured.out == ""
    assert "evil_tool_xyz" not in captured.err
    events = [json.loads(line) for line in captured.err.splitlines() if line.strip()]
    assert len(events) == 1
    assert events[0]["tool"] == "unknown"
    assert events[0]["error_code"] == "INVALID_INPUT"


def test_invalid_hostname_fails_immediately_when_dns_executor_saturated() -> None:
    """QA-C2-L2: Invalid hostnames fail immediately without queueing on _DNS_EXECUTOR."""
    from netrecon_mcp.targets import TargetValidationError
    from netrecon_mcp.tools import _DNS_EXECUTOR, _resolve_with_timeout

    started_events = [threading.Event() for _ in range(8)]
    release = threading.Event()

    def block_worker(idx: int) -> None:
        started_events[idx].set()
        release.wait(timeout=10.0)

    futures = [_DNS_EXECUTOR.submit(block_worker, i) for i in range(8)]
    try:
        for ev in started_events:
            assert ev.wait(timeout=2.0), "DNS executor worker did not start"

        cfg = load_config({})
        limiter = ConcurrencyLimiter()
        runner_called = False

        async def spy_runner(*args: Any, **kwargs: Any) -> CommandResult:
            nonlocal runner_called
            runner_called = True
            return CommandResult(exit_code=0, stdout="", stderr="", truncated=False)

        started_direct = time.monotonic()
        with pytest.raises(TargetValidationError):
            asyncio.run(_resolve_with_timeout("bad host!", cfg.allowed_cidrs, None, 5.0))
        elapsed_direct = time.monotonic() - started_direct
        assert elapsed_direct < 1.0

        started_tool = time.monotonic()
        res = asyncio.run(
            execute_tool(
                "ping",
                {"target": "bad host!"},
                cfg,
                limiter,
                runner=spy_runner,
            )
        )
        elapsed_tool = time.monotonic() - started_tool
        assert elapsed_tool < 1.0
        assert runner_called is False
        assert res["ok"] is False
        assert res["error"] is not None
        assert res["error"]["code"] == "TARGET_DENIED"
    finally:
        release.set()
        for fut in futures:
            fut.result(timeout=5.0)


def test_whois_lookup_invalid_domain_fails_before_resolving_whois_server() -> None:
    """QA-C2-L2: Invalid whois domain fails before resolving config.whois_server."""
    cfg = load_config({"MCP_WHOIS_SERVER": "whois.iana.org"})
    limiter = ConcurrencyLimiter()
    resolver_called = False
    runner_called = False

    def spy_resolver(_host: str) -> list[str]:
        nonlocal resolver_called
        resolver_called = True
        return ["192.0.32.59"]

    async def spy_runner(*args: Any, **kwargs: Any) -> CommandResult:
        nonlocal runner_called
        runner_called = True
        return CommandResult(exit_code=0, stdout="", stderr="", truncated=False)

    res = asyncio.run(
        execute_tool(
            "whois_lookup",
            {"domain": "not_a_domain"},
            cfg,
            limiter,
            runner=spy_runner,
            resolver=spy_resolver,
        )
    )
    assert res["ok"] is False
    assert res["tool"] == "whois_lookup"
    assert res["error"] is not None
    assert res["error"]["code"] == "TARGET_DENIED"
    assert resolver_called is False
    assert runner_called is False


_PINNED_A3_TOOL_NAMES: list[str] = [
    "ping",
    "nmap_scan",
    "dig_lookup",
    "whois_lookup",
    "tracepath",
    "http_check",
]

_PINNED_A3_TOOL_INPUT_SCHEMAS: dict[str, dict[str, Any]] = {
    "dig_lookup": {
        "additionalProperties": False,
        "properties": {
            "name": {
                "maxLength": 253,
                "minLength": 1,
                "type": "string",
            },
            "server": {"type": "string", "minLength": 1, "maxLength": 253},
            "type": {
                "enum": [
                    "A",
                    "AAAA",
                    "CNAME",
                    "MX",
                    "NS",
                    "PTR",
                    "SOA",
                    "TXT",
                    "CAA",
                    "SRV",
                ],
                "type": "string",
            },
        },
        "required": [
            "name",
            "type",
        ],
        "type": "object",
    },
    "http_check": {
        "additionalProperties": False,
        "properties": {
            "max_redirects": {
                "default": 0,
                "maximum": 3,
                "minimum": 0,
                "type": "integer",
            },
            "method": {
                "enum": [
                    "GET",
                    "HEAD",
                ],
                "type": "string",
            },
            "timeout_s": {
                "default": 10,
                "maximum": 20,
                "minimum": 1,
                "type": "integer",
            },
            "url": {
                "maxLength": 2048,
                "minLength": 1,
                "type": "string",
            },
        },
        "required": [
            "url",
            "method",
        ],
        "type": "object",
    },
    "nmap_scan": {
        "additionalProperties": False,
        "properties": {
            "scan_type": {"type": "string", "enum": ["connect", "syn", "udp", "ping"], "default": "connect"},
            "service_detection": {"type": "boolean", "default": False},
            "os_detection": {"type": "boolean", "default": False},
            "timing": {"type": "string", "enum": ["T2", "T3", "T4"], "default": "T3"},
            "reason": {"type": "boolean", "default": False},
            "skip_discovery": {"type": "boolean", "default": True},
            "top_ports": {"type": "integer", "minimum": 1, "maximum": 100},
            "ports": {
                "items": {
                    "maximum": 65535,
                    "minimum": 1,
                    "type": "integer",
                },
                "maxItems": 20,
                "minItems": 1,
                "type": "array",
                "uniqueItems": True,
            },
            "target": {
                "maxLength": 253,
                "minLength": 1,
                "type": "string",
            },
        },
        "required": [
            "target",
        ],
        "type": "object",
    },
    "ping": {
        "additionalProperties": False,
        "properties": {
            "target": {
                "maxLength": 253,
                "minLength": 1,
                "type": "string",
            },
        },
        "required": [
            "target",
        ],
        "type": "object",
    },
    "tracepath": {
        "additionalProperties": False,
        "properties": {
            "target": {
                "maxLength": 253,
                "minLength": 1,
                "type": "string",
            },
        },
        "required": [
            "target",
        ],
        "type": "object",
    },
    "whois_lookup": {
        "additionalProperties": False,
        "properties": {
            "domain": {
                "maxLength": 253,
                "minLength": 1,
                "type": "string",
            },
        },
        "required": [
            "domain",
        ],
        "type": "object",
    },
}

_FORBIDDEN_DESCRIPTION_TERMS: tuple[str, ...] = (
    "copilot",
    "microsoft",
    "m365",
    "claude",
    "cursor",
    "grok",
    "openai",
    "anthropic",
    "gemini",
)


def test_tool_names_input_schemas_and_descriptions_pinned_to_a3_base() -> None:
    """Pin tool names, input schemas, and neutral bounded descriptions against A3 base."""
    from mcp.types import ListToolsRequest

    from netrecon_mcp.config import Config
    from netrecon_mcp.server import create_server

    assert list(TOOL_NAMES) == _PINNED_A3_TOOL_NAMES
    assert set(TOOL_INPUT_SCHEMAS.keys()) == set(_PINNED_A3_TOOL_INPUT_SCHEMAS.keys())
    for tool_name, pinned_schema in _PINNED_A3_TOOL_INPUT_SCHEMAS.items():
        assert TOOL_INPUT_SCHEMAS[tool_name] == pinned_schema

    server = create_server(Config(transport="stdio"))
    list_tools_handler = server.request_handlers[ListToolsRequest]
    result = asyncio.run(list_tools_handler(ListToolsRequest()))
    tools = result.root.tools

    assert [tool.name for tool in tools] == _PINNED_A3_TOOL_NAMES
    for tool in tools:
        assert tool.inputSchema == _PINNED_A3_TOOL_INPUT_SCHEMAS[tool.name]
        assert isinstance(tool.description, str)
        assert len(tool.description.strip()) > 0
        assert len(tool.description) <= 300
        desc_lower = tool.description.lower()
        for forbidden in _FORBIDDEN_DESCRIPTION_TERMS:
            assert forbidden not in desc_lower, (
                f"Tool {tool.name!r} description contains forbidden term {forbidden!r}"
            )


def test_dig_pasta_default_and_explicit_denial(tmp_path: Any) -> None:
    from netrecon_mcp.tools import resolve_dig_server

    resolv = tmp_path / "resolv.conf"
    resolv.write_text("nameserver 169.254.1.1\n")
    cfg = load_config({"MCP_ALLOWED_CIDRS": "1.1.1.0/24"})
    assert resolve_dig_server(allowed_cidrs=cfg.allowed_cidrs, resolv_conf_path=str(resolv)) == "169.254.1.1"
    calls: list[list[str]] = []

    async def runner(argv: list[str], **kwargs: Any) -> CommandResult:
        calls.append(argv)
        return CommandResult(exit_code=0, stdout="answer", stderr="", truncated=False)

    def run(args: dict[str, Any]) -> dict[str, Any]:
        return asyncio.run(execute_tool("dig_lookup", args, cfg, ConcurrencyLimiter(),
                                        runner=runner, resolv_conf_path=str(resolv)))

    assert run({"name": "example.com", "type": "A"})["ok"] is True
    assert "@169.254.1.1" in calls[0]
    denied = run({"name": "example.com", "type": "A", "server": "169.254.1.1"})
    assert denied["error"]["code"] == "TARGET_DENIED"


@pytest.mark.parametrize("cidrs", ["", "1.1.1.0/24"])
def test_dig_public_server_is_pinned(cidrs: str) -> None:
    cfg = load_config({"MCP_ALLOWED_CIDRS": cidrs})
    calls: list[list[str]] = []

    async def runner(argv: list[str], **kwargs: Any) -> CommandResult:
        calls.append(argv)
        return CommandResult(exit_code=0, stdout="answer", stderr="", truncated=False)

    result = asyncio.run(execute_tool(
        "dig_lookup", {"name": "example.com", "type": "A", "server": "dns.public.example"},
        cfg, ConcurrencyLimiter(), runner=runner, resolver=lambda _host: ["1.1.1.1"],
    ))
    assert result["ok"] is True
    assert "@1.1.1.1" in calls[0]


@pytest.mark.parametrize(("options", "flags", "ports"), [
    ({}, ["-n", "-Pn", "-sT"], ["-p", "80,443"]),
    ({"scan_type": "syn"}, ["--privileged", "-n", "-Pn", "-sS"], ["-p", "80,443"]),
    ({"scan_type": "udp"}, ["--privileged", "-n", "-Pn", "-sU"], ["-p", "80,443"]),
    ({"service_detection": True}, ["-n", "-Pn", "-sT", "-sV", "--datadir", "/etc/netrecon/nmap-empty"], ["-p", "80,443"]),
    ({"scan_type": "ping"}, ["-n", "-sn"], []),
    ({"os_detection": True}, ["--privileged", "-n", "-Pn", "-sT", "-O", "--osscan-limit"], ["-p", "80,443"]),
])
def test_nmap_exact_modes(options: dict[str, Any], flags: list[str], ports: list[str]) -> None:
    address = "93.184.216.34"
    assert build_nmap_argv(address, [80, 443] if ports else None, **options) == [
        "/usr/bin/nmap", *flags, "--max-retries", "1", "--host-timeout", "25s", *ports, "--", address,
    ]
