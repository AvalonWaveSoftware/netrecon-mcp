"""Subprocess runner, timeout/process-group reaping, sanitization, and concurrency tests (V-08..V-10)."""

from __future__ import annotations

import asyncio
import json
import os
import signal
import sys
import time
from pathlib import Path

import pytest

from netrecon_mcp.runner import (
    BusyError,
    CommandResult,
    CommandTimeoutError,
    ConcurrencyLimiter,
    run_command,
)
from netrecon_mcp.sanitize import log_event, sanitize_log_str, sanitize_output


def _is_pid_alive(pid: int) -> bool:
    """Return True if pid exists and is not in zombie ('Z') state (QA-S4-07, QA-C2-L3)."""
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


def test_run_command_timeout_kills_process_group_and_grandchild(tmp_path: Path) -> None:
    """V-08: Timed-out command terminates child and grandchild process group and reaps cleanly."""
    pid_file = tmp_path / "grandchild.pid"
    child_script = (
        "import pathlib, subprocess, sys, time\n"
        "gc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
        f"pathlib.Path({str(pid_file)!r}).write_text(str(gc.pid), encoding='ascii')\n"
        "time.sleep(60)\n"
    )

    started = time.monotonic()
    with pytest.raises(CommandTimeoutError):
        asyncio.run(
            run_command(
                [sys.executable, "-c", child_script],
                timeout_s=0.6,
                max_stdout_bytes=4096,
                max_stderr_bytes=4096,
            )
        )
    elapsed = time.monotonic() - started
    assert elapsed < 4.0

    assert pid_file.exists(), "Child did not spawn grandchild before timeout"
    grandchild_pid = int(pid_file.read_text(encoding="ascii").strip())
    try:
        deadline = time.monotonic() + 1.5
        while _is_pid_alive(grandchild_pid) and time.monotonic() < deadline:
            time.sleep(0.05)
        assert not _is_pid_alive(grandchild_pid), (
            f"Grandchild PID {grandchild_pid} survived process-group kill"
        )
    finally:
        if _is_pid_alive(grandchild_pid):
            try:
                os.kill(grandchild_pid, signal.SIGKILL)
            except ProcessLookupError:
                pass


def test_run_command_timeout_kills_sigterm_ignoring_grandchild_after_leader_exits(
    tmp_path: Path,
) -> None:
    """NR-M3: SIGKILL to process group reaps SIGTERM-ignoring grandchild even if leader already exited."""
    pid_file = tmp_path / "stubborn_grandchild.pid"
    grandchild_code = "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)"
    child_script = (
        "import pathlib, subprocess, sys\n"
        f"gc = subprocess.Popen([sys.executable, '-c', {grandchild_code!r}])\n"
        f"pathlib.Path({str(pid_file)!r}).write_text(str(gc.pid), encoding='ascii')\n"
        "sys.exit(0)\n"
    )

    started = time.monotonic()
    with pytest.raises(CommandTimeoutError):
        asyncio.run(
            run_command(
                [sys.executable, "-c", child_script],
                timeout_s=0.6,
                max_stdout_bytes=4096,
                max_stderr_bytes=4096,
            )
        )
    elapsed = time.monotonic() - started
    assert elapsed < 4.0

    assert pid_file.exists(), "Leader did not spawn grandchild before exiting"
    grandchild_pid = int(pid_file.read_text(encoding="ascii").strip())
    try:
        deadline = time.monotonic() + 1.5
        while _is_pid_alive(grandchild_pid) and time.monotonic() < deadline:
            time.sleep(0.05)
        assert not _is_pid_alive(grandchild_pid), (
            f"SIGTERM-ignoring grandchild PID {grandchild_pid} survived after leader exited"
        )
    finally:
        if _is_pid_alive(grandchild_pid):
            try:
                os.kill(grandchild_pid, signal.SIGKILL)
            except ProcessLookupError:
                pass


def test_run_command_caps_large_stdout_and_stderr_without_deadlock() -> None:
    """V-09: Large child stdout/stderr streams are capped and flagged truncated=True."""
    stdout_res = asyncio.run(
        run_command(
            [
                sys.executable,
                "-c",
                "import sys; sys.stdout.buffer.write(b'A' * 200000); sys.stdout.buffer.flush()",
            ],
            timeout_s=5.0,
            max_stdout_bytes=1024,
            max_stderr_bytes=1024,
        )
    )
    assert isinstance(stdout_res, CommandResult)
    assert stdout_res.exit_code == 0
    assert stdout_res.truncated is True
    assert len(stdout_res.stdout.encode("utf-8")) <= 1024

    stderr_res = asyncio.run(
        run_command(
            [
                sys.executable,
                "-c",
                "import sys; sys.stderr.buffer.write(b'E' * 100000); sys.stderr.buffer.flush()",
            ],
            timeout_s=5.0,
            max_stdout_bytes=1024,
            max_stderr_bytes=1024,
        )
    )
    assert stderr_res.exit_code == 0
    assert stderr_res.truncated is True
    assert len(stderr_res.stderr.encode("utf-8")) <= 1024


def test_run_command_uses_sanitized_minimal_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("NETRECON_PARENT_ENV_SENTINEL", "must_not_inherit")
    res = asyncio.run(
        run_command(
            [sys.executable, "-c", "import json, os; print(json.dumps(dict(os.environ)))"],
            timeout_s=5.0,
            max_stdout_bytes=8192,
            max_stderr_bytes=4096,
        )
    )
    assert res.exit_code == 0
    child_env = json.loads(res.stdout)
    assert "NETRECON_PARENT_ENV_SENTINEL" not in child_env
    assert child_env.get("PATH") == "/usr/bin:/bin"
    assert child_env.get("LC_ALL") == "C.UTF-8"


def test_sanitize_output_truncation_and_control_stripping() -> None:
    """V-09: ANSI/CSI/OSC, C0/C1 controls, bidi overrides stripped; invalid UTF-8 replaced."""
    exact_text, exact_trunc = sanitize_output(b"A" * 64, max_bytes=64)
    assert exact_trunc is False
    assert exact_text == "A" * 64

    over_text, over_trunc = sanitize_output(b"A" * 65, max_bytes=64)
    assert over_trunc is True
    assert len(over_text.encode("utf-8")) <= 64

    csi_text, _ = sanitize_output(b"\x1b[31;1mRED\x1b[0m plain", max_bytes=256)
    assert csi_text == "RED plain"
    assert "\x1b" not in csi_text

    osc_text, _ = sanitize_output(
        b"\x1b]0;injected-title\x07hello \x1b]8;;https://evil.example\x1b\\world\x1b]8;;\x1b\\",
        max_bytes=512,
    )
    assert "\x1b" not in osc_text
    assert "\x07" not in osc_text
    assert "injected-title" not in osc_text
    assert "hello" in osc_text and "world" in osc_text

    c0_text, _ = sanitize_output(b"a\x00b\x07c\x08d\x1fe\tf\ng", max_bytes=256)
    assert c0_text == "abcde\tf\ng"

    c1_raw = "x\x80y\x85z\x9bw\x9fq".encode()
    c1_text, _ = sanitize_output(c1_raw, max_bytes=256)
    assert all(not (0x80 <= ord(ch) <= 0x9F) for ch in c1_text)
    assert "x" in c1_text and "q" in c1_text

    bidi_chars = (
        "\u202a\u202b\u202c\u202d\u202e"
        "\u2066\u2067\u2068\u2069"
        "\u200e\u200f\u061c"
    )
    bidi_text, _ = sanitize_output(f"safe{bidi_chars}text".encode(), max_bytes=256)
    assert bidi_text == "safetext"

    invalid_utf8_text, _ = sanitize_output(b"ok\xff\xfeend", max_bytes=256)
    assert "\ufffd" in invalid_utf8_text
    assert invalid_utf8_text.startswith("ok")
    assert invalid_utf8_text.endswith("end")


def test_sanitize_log_str_and_stderr_only_logging(
    capsys: pytest.CaptureFixture[str],
) -> None:
    cleaned = sanitize_log_str("line1\nFAKE\r\x1b[31m" + ("z" * 100), max_len=32)
    assert "\n" not in cleaned
    assert "\r" not in cleaned
    assert "\x1b" not in cleaned
    assert len(cleaned) <= 32

    log_event("unit_test_event", tool="ping", status="ok")
    captured = capsys.readouterr()
    assert captured.out == ""
    lines = [ln for ln in captured.err.splitlines() if ln.strip()]
    assert len(lines) == 1
    parsed = json.loads(lines[0])
    assert parsed["event"] == "unit_test_event"
    assert parsed["tool"] == "ping"


def test_concurrency_limiter_enforces_per_tool_and_total_caps() -> None:
    """V-10: Max 2 total, max 1 per tool; immediate BusyError without queueing."""

    async def exercise() -> None:
        limiter = ConcurrencyLimiter(max_total=2, max_per_tool=1)

        async with limiter.acquire("ping"):
            with pytest.raises(BusyError):
                async with limiter.acquire("ping"):
                    pass

            async with limiter.acquire("dig_lookup"):
                with pytest.raises(BusyError):
                    async with limiter.acquire("whois_lookup"):
                        pass

        # Verify slots released after normal exit and after exception
        with pytest.raises(RuntimeError):
            async with limiter.acquire("ping"):
                raise RuntimeError("simulated failure")

        async with limiter.acquire("ping"), limiter.acquire("whois_lookup"):
            pass

    asyncio.run(exercise())


@pytest.mark.parametrize(
    "proc_exc",
    [
        PermissionError("hidepid restricted /proc"),
        FileNotFoundError("no /proc mounted"),
    ],
)
def test_is_pid_alive_fails_closed_when_proc_stat_unreadable(
    monkeypatch: pytest.MonkeyPatch,
    proc_exc: OSError,
) -> None:
    """QA-C2-L3: Unreadable /proc/<pid>/stat while os.kill(pid, 0) succeeds must fail closed via pytest.skip."""

    def fake_kill(_pid: int, _sig: int) -> None:
        return None

    def fake_read_text(self: Path, *args: object, **kwargs: object) -> str:
        raise proc_exc

    monkeypatch.setattr(os, "kill", fake_kill)
    monkeypatch.setattr(Path, "read_text", fake_read_text)

    with pytest.raises(pytest.skip.Exception):
        _is_pid_alive(999999)


def test_is_pid_alive_returns_false_when_process_exits_in_race(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """QA-C2-L3: FileNotFoundError on /proc/<pid>/stat followed by ProcessLookupError returns False."""
    kill_calls = 0

    def fake_kill(_pid: int, _sig: int) -> None:
        nonlocal kill_calls
        kill_calls += 1
        if kill_calls >= 2:
            raise ProcessLookupError("process exited")

    def fake_read_text(self: Path, *args: object, **kwargs: object) -> str:
        raise FileNotFoundError("gone")

    monkeypatch.setattr(os, "kill", fake_kill)
    monkeypatch.setattr(Path, "read_text", fake_read_text)

    assert _is_pid_alive(999999) is False
    assert kill_calls == 2


@pytest.mark.parametrize("osc", [b"\x1b]", "\x9d".encode()])
@pytest.mark.parametrize("newline", [b"\n", b"\r\n"])
def test_unterminated_osc_preserves_following_lines(osc: bytes, newline: bytes) -> None:
    raw = b"before " + osc + b"untrusted title" + newline + b"next line\nlast line"
    cleaned, truncated = sanitize_output(raw, max_bytes=1024)
    assert cleaned == "before \nnext line\nlast line"
    assert truncated is False
