"""Cycle 7 remediation tests for HTTP deadline watchdog (G6-M5) and SRPM bounds/fds (G6-L1/L2)."""

from __future__ import annotations

import errno
import hashlib
import importlib.util
import os
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import types
from pathlib import Path
from unittest.mock import patch

import pytest

from netrecon_mcp import http_check
from netrecon_mcp.runner import CommandTimeoutError

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "cycle7_verifier", ROOT / "scripts" / "verify_srpm_and_licenses.py"
)
assert SPEC is not None and SPEC.loader is not None
verifier = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = verifier
SPEC.loader.exec_module(verifier)

SRPM_NAME = "nmap-7.92-11.fc44.src.rpm"
MANIFEST_LINE = f"nmap-4:7.92-11.fc44.x86_64\t{SRPM_NAME}\tMIT\n"


def _count_open_fds() -> int:
    """Return the current process open file descriptor count (Linux /proc/self/fd with fallback)."""
    for fd_dir in ("/proc/self/fd", "/dev/fd"):
        if os.path.isdir(fd_dir):
            return len(os.listdir(fd_dir))
    count = 0
    for fd in range(0, 1024):
        try:
            os.fstat(fd)
        except OSError as exc:
            if exc.errno == errno.EBADF:
                continue
        count += 1
    return count


def _make_srpm_fixture(tmp_path: Path, payload: bytes) -> tuple[Path, Path, Path]:
    manifest = tmp_path / "rpm-manifest.txt"
    manifest.write_text(MANIFEST_LINE)
    srpm_path = tmp_path / SRPM_NAME
    srpm_path.write_bytes(payload)
    rpm_bin = tmp_path / "rpm"
    rpm_bin.write_text("#!/bin/sh\nexit 0\n")
    rpm_bin.chmod(0o700)
    return manifest, srpm_path, rpm_bin


def _fake_rpm_run(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
    if "-qp" in argv:
        return subprocess.CompletedProcess(argv, 0, f"1\t(none)\tnmap\t4\t{SRPM_NAME}\n", "")
    return subprocess.CompletedProcess(argv, 0, "OK\n", "")


# ---------------------------------------------------------------------------
# G6-M5 (CWE-400): Whole-request preemptive watchdog & per-operation idle timeout
# ---------------------------------------------------------------------------


def test_http_slow_trickle_post_handshake_read_obeys_deadline() -> None:
    """G6-M5: Slow-trickle response headers (1 byte / 0.15s) fail closed within deadline."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    stop = threading.Event()
    bytes_sent = 0

    def trickle_server() -> None:
        nonlocal bytes_sent
        try:
            conn, _ = listener.accept()
        except OSError:
            return
        with conn:
            conn.settimeout(2.0)
            req = bytearray()
            try:
                while b"\r\n\r\n" not in req and len(req) < 8192:
                    chunk = conn.recv(1024)
                    if not chunk:
                        break
                    req.extend(chunk)
            except OSError:
                return
            payload = b"HTTP/1.1 200 OK\r\nX-Trickle: " + b"a" * 200 + b"\r\n\r\n"
            for byte in payload:
                if stop.wait(0.15):
                    return
                try:
                    conn.sendall(bytes([byte]))
                    bytes_sent += 1
                except OSError:
                    return

    thread = threading.Thread(target=trickle_server, daemon=True)
    thread.start()
    start = time.monotonic()
    try:
        with patch.object(http_check, "_resolve", return_value="127.0.0.1"):
            result = http_check.run_http_check(
                "http://example.com/trickle",
                "GET",
                timeout_s=1,
                _connect_port_override=port,
            )
        elapsed = time.monotonic() - start
    finally:
        stop.set()
        listener.close()
        thread.join(timeout=2.0)

    assert result["ok"] is False
    assert result["error"]["code"] == "TIMEOUT", result
    assert elapsed < 1.8
    assert bytes_sent >= 2


def test_http_stalled_write_interrupted_by_watchdog_within_deadline() -> None:
    """G6-M5: Watchdog interrupts a blocked sendall() and closes the dup'd socket cleanly."""

    class _DupHandle:
        def __init__(self, parent: _StalledWriteSocket) -> None:
            self._parent = parent

        def shutdown(self, _how: int) -> None:
            self._parent.shutdown_called = True
            self._parent.interrupted.set()

        def close(self) -> None:
            self._parent.dup_closed = True
            self._parent.interrupted.set()

    class _StalledWriteSocket:
        def __init__(self) -> None:
            self.interrupted = threading.Event()
            self.shutdown_called = False
            self.dup_closed = False
            self.closed = False
            self.timeouts: list[float] = []

        def __enter__(self) -> _StalledWriteSocket:
            return self

        def __exit__(self, *_args: object) -> None:
            self.close()

        def dup(self) -> _DupHandle:
            return _DupHandle(self)

        def settimeout(self, timeout: float) -> None:
            self.timeouts.append(timeout)

        def sendall(self, _data: bytes) -> None:
            if not self.interrupted.wait(timeout=5.0):
                raise AssertionError("sendall() was not interrupted by deadline watchdog")
            raise BrokenPipeError("Socket forcibly shut down by watchdog")

        def close(self) -> None:
            self.closed = True

    fake_sock = _StalledWriteSocket()
    start = time.monotonic()
    with (
        patch.object(http_check, "_resolve", return_value="127.0.0.1"),
        patch.object(http_check, "_connect", return_value=fake_sock),
    ):
        result = http_check.run_http_check(
            "http://example.com/stalled-write",
            "GET",
            timeout_s=1,
            _connect_port_override=80,
        )
    elapsed = time.monotonic() - start

    assert result["ok"] is False
    assert result["error"]["code"] == "TIMEOUT", result
    assert elapsed < 1.8
    assert fake_sock.shutdown_called is True
    assert fake_sock.dup_closed is True
    assert fake_sock.closed is True
    assert fake_sock.timeouts and all(t <= http_check.IDLE_IO_TIMEOUT for t in fake_sock.timeouts)


def test_http_idle_io_timeout_bounds_silent_peer_before_overall_deadline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """G6-M5: Per-operation idle timeout fails closed even when overall timeout_s is larger."""
    monkeypatch.setattr(http_check, "IDLE_IO_TIMEOUT", 0.35)
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    stop = threading.Event()

    def silent_server() -> None:
        try:
            conn, _ = listener.accept()
        except OSError:
            return
        with conn:
            conn.settimeout(2.0)
            try:
                conn.recv(4096)
            except OSError:
                return
            stop.wait(4.0)

    thread = threading.Thread(target=silent_server, daemon=True)
    thread.start()
    start = time.monotonic()
    try:
        with patch.object(http_check, "_resolve", return_value="127.0.0.1"):
            result = http_check.run_http_check(
                "http://example.com/silent",
                "GET",
                timeout_s=5,
                _connect_port_override=port,
            )
        elapsed = time.monotonic() - start
    finally:
        stop.set()
        listener.close()
        thread.join(timeout=2.0)

    assert result["ok"] is False
    assert result["error"]["code"] == "TIMEOUT", result
    assert elapsed < 1.5


def test_deadline_watchdog_interrupts_real_socketpair_and_leaks_zero_fds() -> None:
    """G6-M5: Real OS dup()+shutdown() interrupts recv() on deadline with zero leaked fds."""
    before_fds = _count_open_fds()
    client, peer = socket.socketpair()
    try:
        deadline = time.monotonic() + 0.3
        start = time.monotonic()
        with pytest.raises(CommandTimeoutError):
            with http_check._deadline_watchdog(client, deadline):
                # Deliberately set socket timeout much larger than deadline so only watchdog fires.
                client.settimeout(5.0)
                data = client.recv(1)
                if not data:
                    raise ValueError("Incomplete headers")
        elapsed = time.monotonic() - start
        assert elapsed < 1.2
    finally:
        client.close()
        peer.close()
    assert _count_open_fds() == before_fds


# ---------------------------------------------------------------------------
# G6-L1 (CWE-770): Bounded SRPM snapshot copy
# ---------------------------------------------------------------------------


def test_srpm_copy_rejects_oversized_file_and_cleans_temp_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """G6-L1: SRPM larger than MAX_SRPM_BYTES fails closed with ValueError and no leftover dir."""
    monkeypatch.setattr(verifier, "MAX_SRPM_BYTES", 1024)
    manifest, srpm_path, rpm_bin = _make_srpm_fixture(tmp_path, b"X" * 2048)

    created_dirs: list[Path] = []
    real_tempdir = tempfile.TemporaryDirectory

    class _TrackingTempDir(real_tempdir):
        def __enter__(self) -> str:
            path = super().__enter__()
            created_dirs.append(Path(path))
            return path

    with (
        patch.object(verifier, "RPM_BIN", rpm_bin),
        patch.object(verifier.tempfile, "TemporaryDirectory", _TrackingTempDir),
        patch.object(verifier.subprocess, "run") as mock_run,
    ):
        with pytest.raises(ValueError, match=r"SRPM exceeds maximum allowed size of 1024 bytes"):
            verifier.verify_srpm_match(manifest, srpm_file=srpm_path, skip_signature=True)

    mock_run.assert_not_called()
    assert len(created_dirs) == 1
    assert not created_dirs[0].exists()


def test_srpm_streaming_copy_enforces_byte_cap_even_if_fstat_size_grows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """G6-L1: Streaming total_bytes check rejects oversized copy even if initial st_size is 0."""
    monkeypatch.setattr(verifier, "MAX_SRPM_BYTES", 1024)
    monkeypatch.setattr(verifier, "HASH_CHUNK_BYTES", 512)
    manifest, srpm_path, rpm_bin = _make_srpm_fixture(tmp_path, b"Y" * 2048)

    real_fstat = os.fstat
    srpm_ino = srpm_path.stat().st_ino

    def fake_fstat(fd: int) -> object:
        st = real_fstat(fd)
        if st.st_ino == srpm_ino:
            return types.SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_size=0)
        return st

    created_dirs: list[Path] = []
    real_tempdir = tempfile.TemporaryDirectory

    class _TrackingTempDir(real_tempdir):
        def __enter__(self) -> str:
            path = super().__enter__()
            created_dirs.append(Path(path))
            return path

    with (
        patch.object(verifier, "RPM_BIN", rpm_bin),
        patch.object(verifier.os, "fstat", side_effect=fake_fstat),
        patch.object(verifier.tempfile, "TemporaryDirectory", _TrackingTempDir),
        patch.object(verifier.subprocess, "run") as mock_run,
    ):
        with pytest.raises(ValueError, match=r"SRPM exceeds maximum allowed size of 1024 bytes"):
            verifier.verify_srpm_match(manifest, srpm_file=srpm_path, skip_signature=True)

    mock_run.assert_not_called()
    assert len(created_dirs) == 1
    assert not created_dirs[0].exists()


# ---------------------------------------------------------------------------
# G6-L2 (CWE-775): Zero file descriptor leaks & single manifest read
# ---------------------------------------------------------------------------


def test_srpm_verification_no_fd_leaks_and_reads_manifest_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """G6-L2: Open fd count does not increase on normal, oversized, or fdopen-failure paths."""
    payload = b"valid srpm content for fd leak testing"
    manifest, srpm_path, rpm_bin = _make_srpm_fixture(tmp_path, payload)

    # (a) Normal SRPM snapshot/verification — zero fd leaks and single manifest parse.
    before_normal = _count_open_fds()
    with (
        patch.object(verifier, "RPM_BIN", rpm_bin),
        patch.object(verifier.subprocess, "run", side_effect=_fake_rpm_run),
        patch.object(
            verifier, "parse_rpm_manifest", wraps=verifier.parse_rpm_manifest
        ) as parse_spy,
    ):
        result = verifier.verify_srpm_match(manifest, srpm_file=srpm_path, skip_signature=True)
    after_normal = _count_open_fds()
    assert result["srpm_sha256"] == hashlib.sha256(payload).hexdigest()
    assert parse_spy.call_count == 1
    assert after_normal <= before_normal

    # (b) Oversized SRPM error — zero fd leaks.
    oversized_dir = tmp_path / "oversized"
    oversized_dir.mkdir()
    ov_manifest, ov_srpm, ov_rpm = _make_srpm_fixture(oversized_dir, b"Z" * 2048)
    monkeypatch.setattr(verifier, "MAX_SRPM_BYTES", 1024)
    before_oversized = _count_open_fds()
    with patch.object(verifier, "RPM_BIN", ov_rpm):
        with pytest.raises(ValueError, match=r"SRPM exceeds maximum allowed size of 1024 bytes"):
            verifier.verify_srpm_match(ov_manifest, srpm_file=ov_srpm, skip_signature=True)
    after_oversized = _count_open_fds()
    assert after_oversized <= before_oversized

    # (c) Monkeypatched os.fdopen raising OSError on the 2nd call (dest_fd) — zero fd leaks.
    monkeypatch.setattr(verifier, "MAX_SRPM_BYTES", 100 * 1024 * 1024)
    real_fdopen = os.fdopen
    snapshot_calls = 0

    def fail_on_second_fdopen(fd: int, mode: str = "r", *args: object, **kwargs: object) -> object:
        nonlocal snapshot_calls
        snapshot_calls += 1
        if snapshot_calls == 2:
            raise OSError("simulated os.fdopen failure on dest_fd")
        return real_fdopen(fd, mode, *args, **kwargs)

    dest_file = tmp_path / "private_dest.src.rpm"
    before_fdopen_direct = _count_open_fds()
    with patch.object(verifier.os, "fdopen", side_effect=fail_on_second_fdopen):
        with pytest.raises(OSError, match="simulated os.fdopen failure on dest_fd"):
            verifier._snapshot_srpm_to_private(srpm_path, dest_file)
    after_fdopen_direct = _count_open_fds()
    assert snapshot_calls == 2
    assert after_fdopen_direct <= before_fdopen_direct

    # Also verify full verify_srpm_match path when os.fdopen fails on dest_fd ("wb") or src_fd.
    for fail_on_call in (2, 3):
        full_calls = 0

        def fail_on_nth_fdopen(
            fd: int,
            mode: str = "r",
            *args: object,
            _target: int = fail_on_call,
            **kwargs: object,
        ) -> object:
            nonlocal full_calls
            full_calls += 1
            if full_calls == _target:
                raise OSError(f"simulated os.fdopen failure on call {_target}")
            return real_fdopen(fd, mode, *args, **kwargs)

        before_full = _count_open_fds()
        with (
            patch.object(verifier, "RPM_BIN", rpm_bin),
            patch.object(verifier.os, "fdopen", side_effect=fail_on_nth_fdopen),
        ):
            expected_msg = f"simulated os.fdopen failure on call {fail_on_call}"
            with pytest.raises(OSError, match=expected_msg):
                verifier.verify_srpm_match(manifest, srpm_file=srpm_path, skip_signature=True)
        after_full = _count_open_fds()
        assert full_calls == fail_on_call
        assert after_full <= before_full
