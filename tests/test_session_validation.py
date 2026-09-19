from __future__ import annotations

import json
import time

import pytest

from golem.errors import CommandError, GolemError
from golem.session import Session, State, _install_error


@pytest.mark.parametrize(
    "package", ["com.example.app", "a.b2_c3", "org.example.target_1"]
)
def test_package_validation_accepts_android_ids(package):
    assert Session._validate_package(package) == package


@pytest.mark.parametrize(
    "package", ["", "../escape", "com.example;id", "com example.app", "-bad.app"]
)
def test_package_validation_rejects_shell_syntax(package):
    with pytest.raises(GolemError) as failure:
        Session._validate_package(package)
    assert failure.value.code == "invalid_package"


def test_legacy_install_failure_has_explicit_local_lab_recovery():
    error = _install_error(
        "Failure [INSTALL_FAILED_DEPRECATED_SDK_VERSION]",
        ["adb", "install", "legacy.apk"],
        1,
    )

    assert isinstance(error, CommandError)
    assert error.code == "apk_install_failed"
    assert any("--bypass-low-target-sdk-block" in hint for hint in error.hints)


def test_session_uses_the_same_policy_gate_for_direct_callers(tmp_path):
    profile = tmp_path / "profile"
    manifest = tmp_path / "scope.json"
    manifest.write_text(json.dumps({
        "version": 1,
        "name": "one package",
        "mode": "enforce",
        "expires_at": time.time() + 60,
        "devices": ["emulator-5554"],
        "packages": ["com.example.target"],
        "hosts": [],
        "uri_schemes": [],
        "allowed_actions": ["app.*"],
        "allowed_classes": ["local_write"],
    }))
    session = Session("target", object(), profile_dir=profile)
    session._serial = "emulator-5554"
    session.scope_apply(manifest)

    session._authorize("app.start", "local_write", package="com.example.target")
    with pytest.raises(GolemError) as failure:
        session._authorize("app.start", "local_write", package="com.other.app")
    assert failure.value.code == "policy_denied"


@pytest.mark.asyncio
async def test_configured_session_blocks_raw_shell_before_adb(tmp_path):
    manifest = tmp_path / "scope.json"
    manifest.write_text(json.dumps({
        "version": 1,
        "name": "no raw channels",
        "mode": "enforce",
        "expires_at": time.time() + 60,
        "devices": ["emulator-5554"],
        "packages": [],
        "hosts": [],
        "uri_schemes": [],
        "allowed_actions": ["device.shell"],
        "allowed_classes": ["high_risk"],
    }))
    session = Session("target", object(), profile_dir=tmp_path / "profile")
    session._serial = "emulator-5554"
    session._state = State.ACTIVE
    session._d = object()
    session.scope_apply(manifest)

    with pytest.raises(GolemError) as failure:
        await session.shell("am start -n com.other/.Activity")
    assert failure.value.context["reason"] == "raw_shell_not_allowed"


@pytest.mark.asyncio
async def test_back_can_dismiss_android_system_ui_without_expanding_package_scope(tmp_path):
    manifest = tmp_path / "scope.json"
    manifest.write_text(json.dumps({
        "version": 1,
        "name": "one package",
        "mode": "enforce",
        "expires_at": time.time() + 60,
        "devices": ["emulator-5554"],
        "packages": ["com.example.target"],
        "hosts": [],
        "uri_schemes": [],
        "allowed_actions": ["ui.*"],
        "allowed_classes": ["local_write"],
    }))

    class DeviceUi:
        def __init__(self):
            self.keys = []

        def app_current(self):
            return {"package": "com.android.intentresolver"}

        def press(self, key):
            self.keys.append(key)

    session = Session("target", object(), profile_dir=tmp_path / "profile")
    session._serial = "emulator-5554"
    session._state = State.ACTIVE
    session._d = DeviceUi()
    session.scope_apply(manifest)

    await session.press("back")
    assert session._d.keys == ["back"]

    with pytest.raises(GolemError) as failure:
        await session.press("enter")
    assert failure.value.context["reason"] == "package_out_of_scope"
