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
    events = [json.loads(line) for line in gate.audit_path.read_text().splitlines()]
    assert events[0]["type"] == "policy_configured"
    event = events[-1]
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


def test_raw_subchannels_require_a_separate_explicit_capability():
    policy = ScopePolicy(_policy(
        allowed_actions=["device.shell", "instrument.raw"],
        allowed_classes=["high_risk"],
    ))
    shell = policy.decide("device.shell", "high_risk", raw_capability="shell")
    frida = policy.decide("instrument.raw", "high_risk", raw_capability="frida")
    assert shell.reason == "raw_shell_not_allowed"
    assert frida.reason == "raw_frida_not_allowed"


def test_policy_cannot_be_replaced_in_place(tmp_path):
    first = tmp_path / "first.json"
    second = tmp_path / "second.json"
    first.write_text(json.dumps(_policy(name="first")))
    second.write_text(json.dumps(_policy(name="second")))
    gate = PolicyGate(tmp_path / "profile")
    gate.apply(first)

    with pytest.raises(GolemError) as failure:
        gate.apply(second)
    assert failure.value.code == "policy_already_configured"
    assert gate.status()["name"] == "first"


def test_file_transfer_checks_both_host_and_device_paths():
    policy = ScopePolicy(_policy(
        allowed_actions=["device.push"],
        allowed_classes=["local_write"],
        local_paths=["/tmp/fixtures/*"],
        device_paths=["/data/local/tmp/golem/*"],
    ))
    assert policy.decide(
        "device.push",
        "local_write",
        local_path="/tmp/fixtures/canary.txt",
        device_path="/data/local/tmp/golem/canary.txt",
    ).allowed
    assert policy.decide(
        "device.push",
        "local_write",
        local_path="/etc/shadow",
        device_path="/data/local/tmp/golem/canary.txt",
    ).reason == "local_path_out_of_scope"


def test_content_provider_scope_matches_the_complete_uri_path():
    policy = ScopePolicy(_policy(
        allowed_actions=["ipc.provider.query"],
        allowed_classes=["read"],
        actor_packages=["dev.golem.probe"],
        authorities=["com.example.target.items"],
        content_uri_patterns=["content://com.example.target.items/public/*"],
    ))
    allowed = policy.decide(
        "ipc.provider.query",
        "read",
        package="com.example.target",
        actor_package="dev.golem.probe",
        authority="com.example.target.items",
        content_uri="content://com.example.target.items/public/7",
    )
    denied = policy.decide(
        "ipc.provider.query",
        "read",
        package="com.example.target",
        actor_package="dev.golem.probe",
        authority="com.example.target.items",
        content_uri="content://com.example.target.items/private/7",
    )
    assert allowed.allowed is True
    assert denied.reason == "content_uri_out_of_scope"


def test_api_policy_binds_exact_origin_path_and_method():
    policy = ScopePolicy(_policy(
        allowed_actions=["api.diff.run", "api.diff.request"],
        allowed_classes=["read", "remote_write"],
        hosts=["127.0.0.1"],
        uri_schemes=["http"],
        http_origins=["http://127.0.0.1:18080"],
        http_path_patterns=["/fixture/*"],
        http_methods=["GET", "POST"],
    ))
    assert policy.decide(
        "api.diff.request",
        "read",
        host="127.0.0.1",
        scheme="http",
        http_origin="http://127.0.0.1:18080",
        http_path="/fixture/item",
        http_method="GET",
    ).allowed
    assert policy.decide(
        "api.diff.request",
        "read",
        host="127.0.0.1",
        scheme="http",
        http_origin="http://127.0.0.1:19090",
        http_path="/fixture/item",
        http_method="GET",
    ).reason == "http_origin_out_of_scope"
    assert policy.decide(
        "api.diff.request",
        "read",
        host="127.0.0.1",
        scheme="http",
        http_origin="http://127.0.0.1:18080",
        http_path="/admin",
        http_method="GET",
    ).reason == "http_path_out_of_scope"
    assert policy.decide(
        "api.diff.request",
        "read",
        host="127.0.0.1",
        scheme="http",
        http_origin="http://127.0.0.1:18080",
        http_path="/fixture/item",
        http_method="DELETE",
    ).reason == "http_method_not_allowed"
