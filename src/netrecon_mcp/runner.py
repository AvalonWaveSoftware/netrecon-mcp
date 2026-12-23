"""Bounded asynchronous subprocess execution."""
import asyncio
import os
import signal
from collections import defaultdict
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass

from .sanitize import sanitize_output


class BusyError(RuntimeError):
    pass


class CommandTimeoutError(RuntimeError):
    pass


@dataclass(frozen=True)
class CommandResult:
    exit_code: int
    stdout: str
    stderr: str
    truncated: bool


class ConcurrencyLimiter:
    def __init__(self, max_total: int = 2, max_per_tool: int = 1):
        if max_total < 1 or max_per_tool < 1:
            raise ValueError("Invalid concurrency limit")
        self.max_total = max_total
        self.max_per_tool = max_per_tool
        self._total = 0
        self._counts: dict[str, int] = defaultdict(int)

    @asynccontextmanager
    async def acquire(self, tool_name: str) -> AsyncIterator[None]:
        if self._total >= self.max_total or self._counts[tool_name] >= self.max_per_tool:
            raise BusyError("Server busy")
        self._total += 1
        self._counts[tool_name] += 1
        try:
            yield
        finally:
            self._total -= 1
            self._counts[tool_name] -= 1
            if not self._counts[tool_name]:
                del self._counts[tool_name]


async def run_command(argv: Sequence[str], *, timeout_s: float, max_stdout_bytes: int,
                      max_stderr_bytes: int) -> CommandResult:
    if not argv or timeout_s <= 0 or min(max_stdout_bytes, max_stderr_bytes) < 0:
        raise ValueError("Invalid command limits")
    proc = await asyncio.create_subprocess_exec(
        *argv, stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE, close_fds=True, start_new_session=True,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8"})
    pgid = proc.pid

    async def drain(stream: asyncio.StreamReader, limit: int) -> bytes:
        data = bytearray()
        while chunk := await stream.read(65536):
            data.extend(chunk[:max(0, limit + 1 - len(data))])
        return bytes(data)

    async def collect() -> tuple[bytes, bytes]:
        if proc.stdout is None or proc.stderr is None:
            raise RuntimeError("Subprocess pipes unavailable")
        out, err, _ = await asyncio.gather(drain(proc.stdout, max_stdout_bytes),
                                           drain(proc.stderr, max_stderr_bytes), proc.wait())
        return out, err

    task = asyncio.create_task(collect())
    try:
        out, err = await asyncio.wait_for(asyncio.shield(task), timeout_s)
    except (TimeoutError, asyncio.CancelledError) as exc:
        if proc.returncode is None:
            try:
                os.killpg(pgid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                pass
        try:
            await asyncio.wait_for(asyncio.shield(task), 0.5)
        except TimeoutError:
            pass
        try:
            os.killpg(pgid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        await proc.wait()
        try:
            await asyncio.wait_for(task, 1.0)
        except TimeoutError:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
        if isinstance(exc, asyncio.CancelledError):
            raise
        raise CommandTimeoutError("Command timed out") from exc
    stdout, trunc_out = sanitize_output(out, max_stdout_bytes)
    stderr, trunc_err = sanitize_output(err, max_stderr_bytes)
    return CommandResult(proc.returncode, stdout, stderr, trunc_out or trunc_err)
