"""Versioned runtime-event envelope shared by collectors and research tools."""

from __future__ import annotations

import time
import uuid
from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True)
class RuntimeEvent:
    schema_version: int
    id: str
    timestamp: float
    monotonic_ns: int
    source: str
    channel: str
    kind: str
    session: str | None
    device: str | None
    package: str | None
    pid: int | None
    tid: int | None
    uid: int | None
    component: str | None
    correlation_id: str | None
    redaction: str
    payload: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def runtime_event(
    *,
    source: str,
    payload: Any,
    session: str | None = None,
    device: str | None = None,
    package: str | None = None,
    pid: int | None = None,
    correlation_id: str | None = None,
) -> RuntimeEvent:
    """Normalize collector output without claiming unavailable attribution."""
    body = payload if isinstance(payload, dict) else {"value": payload}
    channel = str(body.get("type") or source)
    kind = str(body.get("op") or body.get("event") or body.get("type") or "message")
    return RuntimeEvent(
        schema_version=1,
        id=f"evt_{uuid.uuid4().hex[:16]}",
        timestamp=time.time(),
        monotonic_ns=time.monotonic_ns(),
        source=source,
        channel=channel,
        kind=kind,
        session=session,
        device=device,
        package=package,
        pid=_integer_or_none(body.get("pid", pid)),
        tid=_integer_or_none(body.get("tid")),
        uid=_integer_or_none(body.get("uid")),
        component=_text_or_none(body.get("component")),
        correlation_id=correlation_id,
        redaction="collector_redacted" if _contains_redacted_fields(body) else "metadata_only",
        payload=body,
    )


def new_correlation_id(prefix: str = "trace") -> str:
    return f"{prefix}_{uuid.uuid4().hex[:16]}"


def _contains_redacted_fields(value: Any) -> bool:
    if isinstance(value, dict):
        return any(
            "preview" in str(key).lower()
            or "redact" in str(key).lower()
            or _contains_redacted_fields(item)
            for key, item in value.items()
        )
    if isinstance(value, (list, tuple)):
        return any(_contains_redacted_fields(item) for item in value)
    return "<redacted>" in value if isinstance(value, str) else False


def _integer_or_none(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _text_or_none(value: Any) -> str | None:
    return str(value) if value is not None else None
