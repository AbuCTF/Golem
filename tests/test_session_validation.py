from __future__ import annotations

import json
import io
import time
from types import SimpleNamespace

import pytest
from PIL import Image

from golem.errors import CommandError, GolemError
from golem.observe import Element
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
    assert failure.value.context["reason"] == "actor_package_out_of_scope"


@pytest.mark.asyncio
async def test_scope_can_allow_picker_ui_without_expanding_target_packages(tmp_path):
    manifest = tmp_path / "scope.json"
    manifest.write_text(json.dumps({
        "version": 1,
        "name": "target and picker",
        "mode": "enforce",
        "expires_at": time.time() + 60,
        "devices": ["emulator-5554"],
        "packages": ["com.example.target"],
        "actor_packages": ["com.google.android.documentsui"],
        "hosts": [],
        "uri_schemes": [],
        "allowed_actions": ["ui.*"],
        "allowed_classes": ["local_write"],
    }))

    class DeviceUi:
        def __init__(self):
            self.clicks = []
            self.info = {"displayWidth": 1080, "displayHeight": 2400, "screenOn": False}

        def app_current(self):
            return {"package": "com.google.android.documentsui", "activity": ".FilesActivity"}

        def click(self, x, y):
            self.clicks.append((x, y))

    session = Session("target", object(), profile_dir=tmp_path / "profile")
    session._serial = "emulator-5554"
    session._state = State.ACTIVE
    session._d = DeviceUi()
    session.scope_apply(manifest)
    element = Element(
        0, "android.widget.TextView", "sample.txt", "", "", (10, 20, 110, 120),
        True, False, False, None, True,
    )

    await session.tap(element)

    assert session._d.clicks == [(60, 70)]


@pytest.mark.asyncio
async def test_tap_resolves_accessibility_description(tmp_path):
    class Selector:
        def __init__(self, device, exists):
            self.device = device
            self.exists = exists
            self.info = {"bounds": {"left": 20, "top": 40, "right": 120, "bottom": 140}}

        def click(self):
            self.device.clicked += 1

    class DeviceUi:
        info = {"displayWidth": 1080, "displayHeight": 2400, "screenOn": False}

        def __init__(self):
            self.clicked = 0

        def __call__(self, **query):
            return Selector(self, query.get("description") == "Open drawer")

        def app_current(self):
            return {"package": "com.example.target", "activity": ".MainActivity"}

        def click(self, x, y):
            assert (x, y) == (70, 90)
            self.clicked += 1

    session = Session("target", object(), profile_dir=tmp_path / "profile")
    session._serial = "emulator-5554"
    session._state = State.ACTIVE
    session._d = DeviceUi()

    await session.tap("Open drawer")

    assert session._d.clicked == 1


@pytest.mark.asyncio
async def test_scope_can_allow_browser_actor_for_linked_web_flows(tmp_path):
    manifest = tmp_path / "scope.json"
    manifest.write_text(json.dumps({
        "version": 1,
        "name": "target and browser",
        "mode": "enforce",
        "expires_at": time.time() + 60,
        "devices": ["emulator-5554"],
        "packages": ["com.example.target"],
        "actor_packages": ["com.android.chrome"],
        "hosts": [],
        "uri_schemes": [],
        "allowed_actions": ["ui.*"],
        "allowed_classes": ["local_write"],
    }))

    class DeviceUi:
        info = {"displayWidth": 1080, "displayHeight": 2400, "screenOn": False}

        def __init__(self):
            self.clicks = []

        def app_current(self):
            return {"package": "com.android.chrome", "activity": ".Main"}

        def click(self, x, y):
            self.clicks.append((x, y))

    session = Session("target", object(), profile_dir=tmp_path / "profile")
    session._serial = "emulator-5554"
    session._state = State.ACTIVE
    session._d = DeviceUi()
    session.scope_apply(manifest)
    element = Element(
        0, "android.widget.Button", "Continue", "", "", (0, 0, 100, 100),
        True, False, False, None, True,
    )

    await session.tap(element)

    assert session._d.clicks == [(50, 50)]


@pytest.mark.asyncio
async def test_tap_supports_bounded_coordinates_for_inaccessible_web_controls(tmp_path):
    class DeviceUi:
        info = {"displayWidth": 1080, "displayHeight": 2400, "screenOn": True}

        def __init__(self):
            self.clicks = []

        def app_current(self):
            return {"package": "com.android.chrome", "activity": ".CustomTabActivity"}

        def click(self, x, y):
            self.clicks.append((x, y))

    session = Session("target", object(), profile_dir=tmp_path / "profile")
    session._serial = "emulator-5554"
    session._state = State.ACTIVE
    session._d = DeviceUi()

    await session.tap("xy:540,1620")

    assert session._d.clicks == [(540, 1620)]


@pytest.mark.asyncio
async def test_tap_rejects_out_of_bounds_coordinates(tmp_path):
    class DeviceUi:
        info = {"displayWidth": 1080, "displayHeight": 2400, "screenOn": True}

        def app_current(self):
            return {"package": "com.example.target", "activity": ".MainActivity"}

    session = Session("target", object(), profile_dir=tmp_path / "profile")
    session._serial = "emulator-5554"
    session._state = State.ACTIVE
    session._d = DeviceUi()

    with pytest.raises(GolemError) as failure:
        await session.tap("xy:1080,2400")

    assert failure.value.code == "tap_coordinates_out_of_bounds"


@pytest.mark.asyncio
async def test_fixture_push_is_bounded_and_policy_gated(tmp_path, monkeypatch):
    fixture = tmp_path / "sample.txt"
    fixture.write_text("synthetic attachment")
    manifest = tmp_path / "scope.json"
    manifest.write_text(json.dumps({
        "version": 1,
        "name": "fixture staging",
        "mode": "enforce",
        "expires_at": time.time() + 60,
        "devices": ["emulator-5554"],
        "packages": [],
        "hosts": [],
        "uri_schemes": [],
        "local_paths": [str(tmp_path / "*")],
        "device_paths": ["/sdcard/Download/golem-*"],
        "allowed_actions": ["fixture.write"],
        "allowed_classes": ["local_write"],
    }))
    calls = []

    async def fake_run(command, **kwargs):
        calls.append((command, kwargs))

    monkeypatch.setattr("golem.session.run", fake_run)
    session = Session("target", object(), profile_dir=tmp_path / "profile")
    session._serial = "emulator-5554"
    session._state = State.ACTIVE
    session._d = object()
    session.scope_apply(manifest)

    result = await session.fixture_push(str(fixture), name="case.txt")

    assert result["device_path"] == "/sdcard/Download/golem-case.txt"
    assert result["mime_type"] == "text/plain"
    assert calls[0][0] == [
        "adb", "-s", "emulator-5554", "push", str(fixture),
        "/sdcard/Download/golem-case.txt",
    ]

    with pytest.raises(GolemError) as failure:
        await session.fixture_push(str(fixture), name="../escape.txt")
    assert failure.value.code == "fixture_name_invalid"


@pytest.mark.asyncio
async def test_open_uri_quotes_remote_shell_and_redacts_output(tmp_path, monkeypatch):
    uri = "https://example.test/share?id=public&mode=test#key=secret&nonce=secret"
    calls = []

    async def fake_run(command, **kwargs):
        calls.append(command)
        return SimpleNamespace(returncode=0, stdout=f"Starting: {uri}", stderr="")

    class DeviceUi:
        info = {"displayWidth": 1080, "displayHeight": 2400, "screenOn": False}

        def app_current(self):
            return {"package": "com.example.target", "activity": ".MainActivity"}

    monkeypatch.setattr("golem.runner.run", fake_run)
    session = Session("target", object(), profile_dir=tmp_path / "profile")
    session._serial = "emulator-5554"
    session._state = State.ACTIVE
    session._d = DeviceUi()

    result = await session.open_uri(uri)

    assert calls[0][:4] == ["adb", "-s", "emulator-5554", "shell"]
    assert calls[0][4].endswith("'https://example.test/share?id=public&mode=test#key=secret&nonce=secret'")
    assert "secret" not in result["uri"]
    assert "secret" not in result["stdout"]
    assert "id=%5BREDACTED%5D" in result["uri"]
    assert result["uri"].endswith("#[REDACTED]")


@pytest.mark.asyncio
async def test_u2_calls_fail_with_a_recoverable_timeout(tmp_path):
    session = Session("target", object(), profile_dir=tmp_path / "profile")
    session.U2_CALL_TIMEOUT_SECONDS = 0.01

    with pytest.raises(GolemError) as failure:
        await session._u2_retry(time.sleep, 0.1)

    assert failure.value.code == "ui_call_timeout"
    assert any("Cold-boot" in hint for hint in failure.value.hints)


@pytest.mark.asyncio
async def test_type_text_falls_back_when_u2_text_injection_hangs(tmp_path, monkeypatch):
    class Focused:
        exists = True

        def set_text(self, _text):
            return None

    class DeviceUi:
        def app_current(self):
            return {"package": "com.example.target", "activity": ".MainActivity"}

        def __call__(self, **_query):
            return Focused()

    session = Session("target", object(), profile_dir=tmp_path / "profile")
    session._serial = "emulator-5554"
    session._state = State.ACTIVE
    session._d = DeviceUi()
    original_retry = session._u2_retry
    fallback = []

    async def retry(fn, *args, **kwargs):
        if getattr(fn, "__name__", "") == "set_text":
            raise GolemError("ui_call_timeout", "hung")
        return await original_retry(fn, *args, **kwargs)

    async def adb_input(text, *, clear):
        fallback.append((text, clear))

    monkeypatch.setattr(session, "_u2_retry", retry)
    monkeypatch.setattr(session, "_adb_input_text", adb_input)

    await session.type_text("hello world")

    assert fallback == [("hello world", False)]


@pytest.mark.asyncio
async def test_adb_text_fallback_keeps_text_out_of_process_arguments(tmp_path, monkeypatch):
    calls = []

    class Process:
        returncode = 0

        async def communicate(self, payload):
            calls.append(payload.decode())
            return b"", b""

    async def create_process(*args, **kwargs):
        calls.append((args, kwargs))
        return Process()

    monkeypatch.setattr("golem.session.asyncio.create_subprocess_exec", create_process)
    session = Session("target", object(), profile_dir=tmp_path / "profile")
    session._serial = "emulator-5554"

    await session._adb_input_text("two words!", clear=True)

    args, kwargs = calls[0]
    assert args == ("adb", "-s", "emulator-5554", "shell")
    assert "two words" not in " ".join(args)
    assert kwargs["stdin"] is not None
    assert "input keycombination 113 29" in calls[1]
    assert "input text 'two%swords!'" in calls[1]


@pytest.mark.asyncio
async def test_screenshot_uses_adb_when_u2_returns_invalid_png(tmp_path, monkeypatch):
    output = tmp_path / "screen.png"
    image = Image.new("RGB", (2, 2), "white")
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    adb_png = buffer.getvalue()
    calls = []

    class InvalidImage:
        def save(self, stream, *, format):
            assert format == "PNG"
            stream.write(b"not a png")

    class Process:
        returncode = 0

        async def communicate(self):
            return adb_png, b""

    async def create_process(*args, **kwargs):
        calls.append((args, kwargs))
        return Process()

    async def u2_retry(*_args, **_kwargs):
        return InvalidImage()

    session = Session("target", object(), profile_dir=tmp_path / "profile")
    session._serial = "emulator-5554"
    session._state = State.ACTIVE
    session._d = SimpleNamespace(screenshot=lambda: None)
    monkeypatch.setattr(session, "_u2_retry", u2_retry)
    monkeypatch.setattr("golem.session.asyncio.create_subprocess_exec", create_process)

    assert await session.screenshot(str(output)) == adb_png
    assert output.read_bytes() == adb_png
    assert calls[0][0] == (
        "adb", "-s", "emulator-5554", "exec-out", "screencap", "-p",
    )


@pytest.mark.asyncio
async def test_screenshot_rejects_invalid_u2_and_adb_output(tmp_path, monkeypatch):
    output = tmp_path / "screen.png"

    class InvalidImage:
        def save(self, stream, *, format):
            stream.write(b"")

    class Process:
        returncode = 0

        async def communicate(self):
            return b"not a png", b""

    async def create_process(*_args, **_kwargs):
        return Process()

    async def u2_retry(*_args, **_kwargs):
        return InvalidImage()

    session = Session("target", object(), profile_dir=tmp_path / "profile")
    session._serial = "emulator-5554"
    session._state = State.ACTIVE
    session._d = SimpleNamespace(screenshot=lambda: None)
    monkeypatch.setattr(session, "_u2_retry", u2_retry)
    monkeypatch.setattr("golem.session.asyncio.create_subprocess_exec", create_process)

    with pytest.raises(GolemError) as failure:
        await session.screenshot(str(output))

    assert failure.value.code == "screenshot_unavailable"
    assert failure.value.context == {
        "serial": "emulator-5554",
        "failures": ["uiautomator2:ValueError", "adb:GolemError"],
    }
    assert not output.exists()


@pytest.mark.asyncio
async def test_frida_package_resolution_prefers_the_main_process(tmp_path, monkeypatch):
    async def fake_run(command, **_kwargs):
        assert command[-4:] == ["ps", "-A", "-o", "PID,NAME"]
        return SimpleNamespace(
            stdout="PID NAME\n90 com.example.target:service\n42 com.example.target\n",
        )

    monkeypatch.setattr("golem.session.run", fake_run)
    session = Session("target", object(), profile_dir=tmp_path / "profile")
    session._serial = "emulator-5554"

    assert await session._pid_for_package("com.example.target") == 42


@pytest.mark.asyncio
async def test_launch_waits_for_android_boot_before_connecting_u2(tmp_path, monkeypatch):
    events = []
    boot_reads = iter(["", "1"])

    class Device:
        async def boot(self):
            events.append("device.boot")
            return "emulator-5556"

    class DeviceUi:
        def __init__(self):
            self.settings = {}

        @property
        def info(self):
            events.append("u2.info")
            return {"displayWidth": 1080, "displayHeight": 2400}

    async def fake_run(command, **_kwargs):
        if command[-1] == "get-state":
            return SimpleNamespace(returncode=0, stdout="device\n", stderr="")
        value = next(boot_reads)
        events.append(f"boot={value}")
        return SimpleNamespace(returncode=0, stdout=f"{value}\n", stderr="")

    def connect(serial):
        assert serial == "emulator-5556"
        events.append("u2.connect")
        return DeviceUi()

    async def no_device_fixes():
        return None

    monkeypatch.setattr("golem.session.run", fake_run)
    monkeypatch.setattr("uiautomator2.connect", connect)
    session = Session("target", Device(), profile_dir=tmp_path / "profile")
    session.UI_BOOT_POLL_SECONDS = 0
    monkeypatch.setattr(session, "_apply_device_fixes", no_device_fixes)

    await session.launch()

    assert events == [
        "device.boot",
        "boot=",
        "boot=1",
        "u2.connect",
        "u2.info",
    ]
    assert session.state == State.ACTIVE
    assert session._d.settings["wait_timeout"] == 10.0


@pytest.mark.asyncio
async def test_boot_timeout_is_structured(tmp_path, monkeypatch):
    async def fake_run(command, **_kwargs):
        value = "device\n" if command[-1] == "get-state" else "\n"
        return SimpleNamespace(returncode=0, stdout=value, stderr="")

    monkeypatch.setattr("golem.session.run", fake_run)
    session = Session("target", object(), profile_dir=tmp_path / "profile")
    session._serial = "emulator-5556"
    session.UI_BOOT_TIMEOUT_SECONDS = 0.01
    session.UI_BOOT_POLL_SECONDS = 0

    with pytest.raises(GolemError) as failure:
        await session._wait_android_boot()

    assert failure.value.code == "android_boot_timeout"
    assert failure.value.context == {
        "serial": "emulator-5556",
        "adb_state": "device",
        "sys_boot_completed": "",
    }


@pytest.mark.asyncio
async def test_observe_recovers_a_disconnected_ui_automation_server(tmp_path, monkeypatch):
    from uiautomator2.exceptions import UiAutomationNotConnectedError

    class DeviceUi:
        def __init__(self):
            self.dumps = 0

        def dump_hierarchy(self):
            self.dumps += 1
            if self.dumps == 1:
                raise UiAutomationNotConnectedError("UiAutomation not connected")
            return '<hierarchy rotation="0" />'

        def app_current(self):
            return {"package": "com.example.target", "activity": ".MainActivity"}

    recoveries = []

    async def recover():
        recoveries.append(True)

    session = Session("target", object(), profile_dir=tmp_path / "profile")
    session._serial = "emulator-5556"
    session._state = State.ACTIVE
    session._d = DeviceUi()
    monkeypatch.setattr(session, "_recover_u2", recover)

    assert await session.observe() == []
    assert recoveries == [True]
    assert session._d.dumps == 2


@pytest.mark.asyncio
async def test_u2_recovery_stops_stale_server_and_starts_a_fresh_one(tmp_path, monkeypatch):
    events = []

    class OldDeviceUi:
        settings = {}

        def stop_uiautomator(self, *, wait):
            events.append(("stop", wait))

    class FreshDeviceUi:
        def __init__(self):
            self.settings = {}

        def start_uiautomator(self):
            events.append("start")

    async def fake_run(command, **kwargs):
        events.append((command[-3:], kwargs["check"]))
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    def connect(serial):
        events.append(("connect", serial))
        return FreshDeviceUi()

    monkeypatch.setattr("golem.session.run", fake_run)
    monkeypatch.setattr("uiautomator2.connect", connect)
    session = Session("target", object(), profile_dir=tmp_path / "profile")
    session._serial = "emulator-5556"
    session._d = OldDeviceUi()

    await session._recover_u2()

    assert events == [
        ("stop", False),
        (["pkill", "-f", "com.wetest.uia2.Main"], False),
        ("connect", "emulator-5556"),
        "start",
    ]
    assert session._d.settings["operation_delay"] == (0.1, 0.1)


@pytest.mark.asyncio
async def test_u2_failure_after_recovery_has_structured_context(tmp_path, monkeypatch):
    from uiautomator2.exceptions import UiAutomationNotConnectedError

    async def recover():
        return None

    def disconnected():
        raise UiAutomationNotConnectedError("UiAutomation not connected")

    session = Session("target", object(), profile_dir=tmp_path / "profile")
    session._serial = "emulator-5556"
    monkeypatch.setattr(session, "_recover_u2", recover)

    with pytest.raises(GolemError) as failure:
        await session._u2_retry(disconnected, _operation="hierarchy dump")

    assert failure.value.code == "ui_automation_unavailable"
    assert failure.value.context == {
        "serial": "emulator-5556",
        "operation": "hierarchy dump",
        "cause": "UiAutomationNotConnectedError",
        "recovery_attempted": True,
    }


@pytest.mark.asyncio
async def test_u2_recovery_failure_preserves_the_cause_code(tmp_path, monkeypatch):
    async def fail_stop():
        raise GolemError("command_timeout", "adb did not respond")

    session = Session("target", object(), profile_dir=tmp_path / "profile")
    session._serial = "emulator-5556"
    monkeypatch.setattr(session, "_stop_u2_server", fail_stop)

    with pytest.raises(GolemError) as failure:
        await session._recover_u2()

    assert failure.value.code == "ui_automation_recovery_failed"
    assert failure.value.context == {
        "serial": "emulator-5556",
        "cause": "GolemError",
        "cause_code": "command_timeout",
    }
