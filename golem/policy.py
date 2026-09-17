"""Machine-readable scope policy for consequential Android test actions."""

from __future__ import annotations

import fnmatch
import json
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import ClassVar
from urllib.parse import urlparse

from golem.errors import GolemError


@dataclass(frozen=True)
class PolicyDecision:
    timestamp: float
    action: str
    classification: str
    allowed: bool
    reason: str
    device: str | None = None
    package: str | None = None
    host: str | None = None
    scheme: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


class ScopePolicy:
    ACTION_CLASSES: ClassVar[set[str]] = {
        "read",
        "local_write",
        "remote_write",
        "destructive",
        "high_volume",
        "high_risk",
    }

    def __init__(self, data: dict):
        if data.get("version") != 1:
            raise GolemError(
                "policy_version_unsupported",
                "scope policy version must be 1",
                context={"version": data.get("version")},
            )
        if data.get("mode") != "enforce":
            raise GolemError("policy_mode_invalid", "scope policy mode must be 'enforce'")
        self.data = data
        self.name = str(data.get("name") or "unnamed scope")
        self.expires_at = float(data.get("expires_at", 0))
        self.devices = _strings(data, "devices")
        self.packages = _strings(data, "packages")
        self.hosts = _strings(data, "hosts")
        self.uri_schemes = _strings(data, "uri_schemes")
        self.allowed_actions = _strings(data, "allowed_actions")
        self.allowed_classes = _strings(data, "allowed_classes")
        invalid_classes = sorted(set(self.allowed_classes) - self.ACTION_CLASSES)
        if invalid_classes:
            raise GolemError(
                "policy_class_invalid",
                "scope policy contains unsupported action classes",
                context={"classes": invalid_classes},
            )

    @classmethod
    def read(cls, path: Path) -> "ScopePolicy":
        try:
            return cls(json.loads(path.read_text()))
        except (json.JSONDecodeError, OSError, TypeError, ValueError) as exc:
            raise GolemError(
                "policy_invalid",
                f"cannot read scope policy at {path}",
                context={"exception": str(exc)},
            ) from exc

    def decide(
        self,
        action: str,
        classification: str,
        *,
        device: str | None = None,
        package: str | None = None,
        host: str | None = None,
        scheme: str | None = None,
    ) -> PolicyDecision:
        now = time.time()
        reason = "allowed"
        allowed = True
        if classification not in self.ACTION_CLASSES:
            allowed, reason = False, "unknown_action_class"
        elif self.expires_at <= now:
            allowed, reason = False, "scope_expired"
        elif not _matches(action, self.allowed_actions):
            allowed, reason = False, "action_not_allowed"
        elif classification not in self.allowed_classes:
            allowed, reason = False, "action_class_not_allowed"
        elif device is not None and not _matches(device, self.devices):
            allowed, reason = False, "device_out_of_scope"
        elif package is not None and not _matches(package, self.packages):
            allowed, reason = False, "package_out_of_scope"
        elif host is not None and not _matches(host, self.hosts):
            allowed, reason = False, "host_out_of_scope"
        elif scheme is not None and not _matches(scheme, self.uri_schemes):
            allowed, reason = False, "uri_scheme_not_allowed"
        return PolicyDecision(
            timestamp=now,
            action=action,
            classification=classification,
            allowed=allowed,
            reason=reason,
            device=device,
            package=package,
            host=host,
            scheme=scheme,
        )


class PolicyGate:
    """Load, apply, audit, and enforce a session's optional scope policy."""

    def __init__(self, profile_dir: Path):
        self.profile_dir = profile_dir
        self.path = profile_dir / "scope.json"
        self.audit_path = profile_dir / "policy-audit.jsonl"

    @property
    def configured(self) -> bool:
        return self.path.is_file()

    def apply(self, source: Path) -> ScopePolicy:
        policy = ScopePolicy.read(source.expanduser().resolve())
        self.profile_dir.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix(".json.tmp")
        temporary.write_text(json.dumps(policy.data, indent=2) + "\n")
        temporary.replace(self.path)
        return policy

    def status(self) -> dict:
        if not self.configured:
            return {
                "configured": False,
                "mode": "legacy_unrestricted",
                "policy_path": str(self.path),
                "warning": "No machine-enforced scope policy is active.",
            }
        policy = ScopePolicy.read(self.path)
        return {
            "configured": True,
            "mode": "enforce",
            "name": policy.name,
            "expires_at": policy.expires_at,
            "expired": policy.expires_at <= time.time(),
            "policy_path": str(self.path),
            "audit_path": str(self.audit_path),
        }

    def authorize(
        self,
        action: str,
        classification: str,
        *,
        device: str | None = None,
        package: str | None = None,
        uri: str | None = None,
        host: str | None = None,
    ) -> PolicyDecision:
        parsed = urlparse(uri) if uri else None
        effective_host = host or (parsed.hostname if parsed else None)
        scheme = parsed.scheme if parsed else None
        if not self.configured:
            return PolicyDecision(
                timestamp=time.time(),
                action=action,
                classification=classification,
                allowed=True,
                reason="policy_not_configured",
                device=device,
                package=package,
                host=effective_host,
                scheme=scheme,
            )
        decision = ScopePolicy.read(self.path).decide(
            action,
            classification,
            device=device,
            package=package,
            host=effective_host,
            scheme=scheme,
        )
        self._audit(decision)
        if not decision.allowed:
            raise GolemError(
                "policy_denied",
                f"scope policy denied {action}: {decision.reason}",
                hints=["Inspect the session scope policy; do not bypass it during a run."],
                context=decision.to_dict(),
            )
        return decision

    def _audit(self, decision: PolicyDecision) -> None:
        self.profile_dir.mkdir(parents=True, exist_ok=True)
        with self.audit_path.open("a") as handle:
            handle.write(json.dumps(decision.to_dict(), default=str) + "\n")


def _strings(data: dict, key: str) -> list[str]:
    value = data.get(key, [])
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise GolemError("policy_invalid", f"scope policy field {key!r} must be a string array")
    return value


def _matches(value: str, patterns: list[str]) -> bool:
    return any(fnmatch.fnmatchcase(value, pattern) for pattern in patterns)
