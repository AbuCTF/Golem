from __future__ import annotations

import json
import time

import pytest

from golem.errors import GolemError
from golem.policy import PolicyGate, ScopePolicy


def _policy(**overrides):
    data = {
        "version": 1,
        "name": "local authorized target",
        "mode": "enforce",
        "expires_at": time.time() + 3600,
        "devices": ["emulator-*"],
        "packages": ["com.example.target"],
        "hosts": ["127.0.0.1", "10.0.2.2"],
        "uri_schemes": ["https", "example"],
        "allowed_actions": ["app.*", "uri.open", "instrument.*"],
        "allowed_classes": ["read", "local_write"],
    }
    data.update(overrides)
    return data


def test_scope_policy_checks_every_supplied_boundary():
    policy = ScopePolicy(_policy())
    decision = policy.decide(
        "uri.open",
        "local_write",
        device="emulator-5554",
        package="com.example.target",
        host="127.0.0.1",
        scheme="https",
    )
    assert decision.allowed is True

    denied = policy.decide(
        "uri.open",
        "local_write",
        device="emulator-5554",
        package="com.example.target",
        host="production.example",
        scheme="https",
    )
    assert denied.allowed is False
    assert denied.reason == "host_out_of_scope"


def test_policy_gate_persists_denied_decisions_to_audit_log(tmp_path):
    source = tmp_path / "authorized.json"
    source.write_text(json.dumps(_policy()))
    gate = PolicyGate(tmp_path / "profile")
    gate.apply(source)

    with pytest.raises(GolemError) as failure:
        gate.authorize(
            "app.clear",
            "destructive",
            device="emulator-5554",
            package="com.example.target",
        )
    assert failure.value.code == "policy_denied"
    event = json.loads(gate.audit_path.read_text().splitlines()[0])
    assert event["allowed"] is False
    assert event["reason"] == "action_class_not_allowed"


def test_expired_policy_fails_closed(tmp_path):
    source = tmp_path / "expired.json"
    source.write_text(json.dumps(_policy(expires_at=time.time() - 1)))
    gate = PolicyGate(tmp_path / "profile")
    gate.apply(source)

    with pytest.raises(GolemError) as failure:
        gate.authorize("app.start", "local_write", package="com.example.target")
    assert failure.value.context["reason"] == "scope_expired"


def test_unconfigured_gate_declares_legacy_mode(tmp_path):
    gate = PolicyGate(tmp_path / "profile")
    assert gate.status()["mode"] == "legacy_unrestricted"
    assert gate.authorize("shell", "high_risk").reason == "policy_not_configured"
