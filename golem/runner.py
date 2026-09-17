"""Safe, timeout-aware subprocess execution with structured diagnostics."""

from __future__ import annotations

import asyncio
import os
import shutil
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from golem.errors import CommandError


@dataclass(frozen=True)
class CommandResult:
    command: list[str]
    returncode: int
    stdout: str
    stderr: str

    def to_dict(self) -> dict:
        return {
            "command": self.command,
            "returncode": self.returncode,
            "stdout": self.stdout,
            "stderr": self.stderr,
        }


def executable(name: str) -> str | None:
    """Return the resolved executable path without invoking a shell."""
    return shutil.which(name)


async def run(
    command: Sequence[str | os.PathLike[str]],
    *,
    cwd: str | os.PathLike[str] | None = None,
    env: Mapping[str, str] | None = None,
    timeout: float = 300,
    check: bool = True,
    error_code: str = "command_failed",
    hints: list[str] | None = None,
) -> CommandResult:
    """Run a command without a shell and return decoded output.

    Both stdout and stderr are drained concurrently. A timed-out process is
    terminated and then killed if it does not exit promptly.
    """
    argv = [os.fspath(part) for part in command]
    if not argv:
        raise ValueError("command cannot be empty")

    resolved = executable(argv[0])
    if resolved is None and not Path(argv[0]).is_file():
        raise CommandError(
            "tool_missing",
            f"required executable is not available: {argv[0]}",
            command=argv,
            hints=hints or [f"Install {argv[0]} and make sure it is on PATH."],
        )

    try:
        proc = await asyncio.create_subprocess_exec(
            *argv,
            cwd=os.fspath(cwd) if cwd is not None else None,
            env=dict(env) if env is not None else None,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
    except OSError as exc:
        raise CommandError(
            "command_start_failed",
            f"could not start {argv[0]}: {exc}",
            command=argv,
            hints=hints,
        ) from exc

    try:
        stdout_bytes, stderr_bytes = await asyncio.wait_for(
            proc.communicate(), timeout=timeout
        )
    except asyncio.CancelledError:
        # Task cancellation must not orphan JADX, apktool, adb, or any other
        # child that was started for the cancelled operation.
        proc.terminate()
        try:
            await asyncio.wait_for(proc.communicate(), timeout=3)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.communicate()
        raise
    except asyncio.TimeoutError as exc:
        proc.terminate()
        try:
            stdout_bytes, stderr_bytes = await asyncio.wait_for(
                proc.communicate(), timeout=3
            )
        except asyncio.TimeoutError:
            proc.kill()
            stdout_bytes, stderr_bytes = await proc.communicate()
        raise CommandError(
            "command_timeout",
            f"command exceeded its {timeout:g}s timeout",
            command=argv,
            returncode=proc.returncode,
            stdout=stdout_bytes.decode(errors="replace"),
            stderr=stderr_bytes.decode(errors="replace"),
            hints=hints,
        ) from exc

    result = CommandResult(
        command=argv,
        returncode=proc.returncode or 0,
        stdout=stdout_bytes.decode(errors="replace"),
        stderr=stderr_bytes.decode(errors="replace"),
    )
    if check and result.returncode != 0:
        raise CommandError(
            error_code,
            f"{argv[0]} exited with status {result.returncode}",
            command=argv,
            returncode=result.returncode,
            stdout=result.stdout,
            stderr=result.stderr,
            hints=hints,
        )
    return result
