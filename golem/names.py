"""Validation for names that become filesystem paths or durable identifiers."""

from __future__ import annotations

import re

from golem.errors import GolemError


_SESSION_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


def validate_session_name(name: str) -> str:
    if (
        not isinstance(name, str)
        or not _SESSION_NAME.fullmatch(name)
        or name in {".", ".."}
    ):
        raise GolemError(
            "session_name_invalid",
            f"invalid session name: {name!r}",
            hints=["Use 1-64 letters, digits, dots, underscores, or hyphens; begin with a letter or digit."],
        )
    return name
