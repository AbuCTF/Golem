"""Structured errors shared by the CLI, daemon, MCP server, and Python API."""

from __future__ import annotations

from typing import Any


class GolemError(RuntimeError):
    """An actionable failure that can be serialized for an agent or UI."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        hints: list[str] | None = None,
        context: dict[str, Any] | None = None,
        recoverable: bool = True,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.hints = hints or []
        self.context = context or {}
        self.recoverable = recoverable

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": False,
            "error": {
                "code": self.code,
                "message": self.message,
                "recoverable": self.recoverable,
                "hints": self.hints,
                "context": self.context,
            },
        }

    def __str__(self) -> str:
        detail = f"[{self.code}] {self.message}"
        if self.hints:
            detail += "\n" + "\n".join(f"  hint: {hint}" for hint in self.hints)
        return detail


class CommandError(GolemError):
    """A subprocess failed, timed out, or could not be started."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        command: list[str],
        returncode: int | None = None,
        stdout: str = "",
        stderr: str = "",
        hints: list[str] | None = None,
        recoverable: bool = True,
    ) -> None:
        context = {
            "command": command,
            "returncode": returncode,
            "stdout_tail": stdout[-4000:],
            "stderr_tail": stderr[-4000:],
        }
        super().__init__(
            code,
            message,
            hints=hints,
            context=context,
            recoverable=recoverable,
        )
