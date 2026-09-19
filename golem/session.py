"""Session — the core abstraction. One named testing context for one app on one device.

Mirrors Hutch's Session: named, stateful (ACTIVE/PAUSED/HIBERNATED), owns all
device interaction through uiautomator2 + ADB.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import time
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from urllib.parse import urlparse

from golem import config
from golem.context import ContextTracker, HealthMonitor, ScreenDiff
from golem.device import Device
from golem.errors import CommandError, GolemError
from golem.evidence import EvidenceStore
from golem.experiments import ExperimentStore
from golem.research import ResearchGraph
from golem.observe import Element, format_elements, parse_hierarchy
from golem.names import validate_session_name
from golem.policy import PolicyGate
from golem.runner import run

log = logging.getLogger(__name__)
_PACKAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+$")
_DISMISSIBLE_SYSTEM_UI_PACKAGES = {
    "com.android.documentsui",
    "com.android.intentresolver",
    "com.android.permissioncontroller",
    "com.android.systemui",
    "com.google.android.documentsui",
    "com.google.android.permissioncontroller",
}


class State(str, Enum):
    ACTIVE = "active"
    PAUSED = "paused"
    HIBERNATED = "hibernated"


@dataclass
class ScreenState:
    activity: str
    package: str
    hierarchy_xml: str
    screen_size: tuple[int, int]
    orientation: str
    keyboard_shown: bool


class Session:
    """Named testing session bound to a device. Owns uiautomator2 connection."""

    DEFAULT_TOLERANCE_MS = 5000

    def __init__(self, name: str, device: Device, *, profile_dir: Path | None = None,
                 device_spec: str = "avd"):
        self.name = validate_session_name(name)
        self.device = device
        self.device_spec = device_spec
        self._state = State.HIBERNATED
        self._d = None  # uiautomator2 Device
        self._serial: str | None = None
        self._profile_dir = profile_dir or (config.PROFILES_DIR / name)
        self._meta: dict = {}
        self.context = ContextTracker()
        self._evidence: EvidenceStore | None = None
        self._health: HealthMonitor | None = None
        self._frida = None
        self._instrument_package: str | None = None
        self._experiments: ExperimentStore | None = None
        self._research: ResearchGraph | None = None
        self._policy = PolicyGate(self._profile_dir)
        self.tolerance_ms = self.DEFAULT_TOLERANCE_MS

    @property
    def state(self) -> State:
        return self._state

    @property
    def profile_dir(self) -> Path:
        return self._profile_dir

    @property
    def evidence(self) -> EvidenceStore:
        if self._evidence is None:
            self._evidence = EvidenceStore(self.name)
        return self._evidence

    @property
    def health(self) -> HealthMonitor:
        if self._health is None:
            if not self._serial:
                raise RuntimeError("no serial — session not launched")
            self._health = HealthMonitor(self._serial)
        return self._health

    @property
    def experiments(self) -> ExperimentStore:
        if self._experiments is None:
            self._experiments = ExperimentStore(self.name)
        return self._experiments

    @property
    def research(self) -> ResearchGraph:
        if self._research is None:
            self._research = ResearchGraph(
                self.name,
                evidence_store=self.evidence,
                experiment_store=self.experiments,
            )
        return self._research

    @property
    def policy(self) -> PolicyGate:
        return self._policy

    def scope_apply(self, path: str | Path) -> dict:
        policy = self.policy.apply(Path(path))
        return {"ok": True, "name": policy.name, **self.policy.status()}

    def scope_status(self) -> dict:
        return self.policy.status()

    def _authorize(
        self,
        action: str,
        classification: str,
        *,
        package: str | None = None,
        actor_package: str | None = None,
        component: str | None = None,
        authority: str | None = None,
        content_uri: str | None = None,
        uri: str | None = None,
        host: str | None = None,
        http_origin: str | None = None,
        http_path: str | None = None,
        http_method: str | None = None,
        local_path: str | None = None,
        device_path: str | None = None,
        raw_capability: str | None = None,
    ) -> None:
        self.policy.authorize(
            action,
            classification,
            device=self._serial,
            package=package,
            actor_package=actor_package,
            component=component,
            authority=authority,
            content_uri=content_uri,
            uri=uri,
            host=host,
            http_origin=http_origin,
            http_path=http_path,
            http_method=http_method,
            local_path=local_path,
            device_path=device_path,
            raw_capability=raw_capability,
        )

    async def health_check(self) -> dict:
        """Run a device health check and return the status as a dict."""
        status = await self.health.check()
        return {
            "device_online": status.device_online,
            "u2_responsive": status.u2_responsive,
            "battery_level": status.battery_level,
            "memory_free_mb": status.memory_free_mb,
            "disk_free_mb": status.disk_free_mb,
            "screen_on": status.screen_on,
            "uptime_seconds": status.uptime_seconds,
        }

    async def launch(self) -> None:
        """Boot device and connect uiautomator2."""
        self._profile_dir.mkdir(parents=True, exist_ok=True)
        self._serial = await self.device.boot()

        import uiautomator2 as u2
        self._d = u2.connect(self._serial)
        self._d.settings["wait_timeout"] = 10.0
        self._d.settings["operation_delay"] = (0.1, 0.1)

        for attempt in range(3):
            try:
                _ = self._d.info
                break
            except Exception:
                if attempt == 2:
                    raise
                log.debug("u2 health check failed, retrying (%d/3)...", attempt + 1)
                await asyncio.sleep(2)
                self._d = u2.connect(self._serial)
                self._d.settings["wait_timeout"] = 10.0
                self._d.settings["operation_delay"] = (0.1, 0.1)

        self._state = State.ACTIVE
        self._save_meta()
        await self._apply_device_fixes()
        log.info("session '%s' launched on %s", self.name, self._serial)

    async def _apply_device_fixes(self) -> None:
        """Disable animations without changing app dependencies or platform services."""
        commands = [
            # kill animations for speed
            "settings put global window_animation_scale 0",
            "settings put global transition_animation_scale 0",
            "settings put global animator_duration_scale 0",
            # fix internet indicator — point captive portal at working URL
            "settings put global captive_portal_https_url https://www.google.com/generate_204",
            "settings put global captive_portal_http_url http://connectivitycheck.gstatic.com/generate_204",
        ]
        for cmd in commands:
            proc = await asyncio.create_subprocess_exec(
                "adb", "-s", self._serial, "shell", cmd,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            await proc.wait()

    async def close(self) -> None:
        """Disconnect u2 but keep device running. State preserved."""
        if self._frida:
            try:
                await self._frida.detach()
            except Exception as exc:  # noqa: BLE001 - teardown must remain best-effort
                log.debug("Frida detach failed while closing %s: %s", self.name, exc)
        self._state = State.HIBERNATED
        self._d = None
        self._instrument_package = None
        self._save_meta()
        log.info("session '%s' hibernated", self.name)

    async def destroy(self) -> None:
        """Shut down device and remove profile."""
        if self._frida:
            try:
                await self._frida.detach()
            except Exception as exc:  # noqa: BLE001 - teardown must not strand the device
                log.debug("Frida detach failed while destroying %s: %s", self.name, exc)
        await self.device.shutdown()
        self._state = State.HIBERNATED
        self._d = None
        self._instrument_package = None
        import shutil
        if self._profile_dir.exists():
            shutil.rmtree(self._profile_dir)
        log.info("session '%s' destroyed", self.name)

    def _require_active(self) -> None:
        if self._state != State.ACTIVE or self._d is None:
            raise GolemError(
                "session_inactive",
                f"session '{self.name}' is not active (state={self._state})",
                hints=["Launch or reopen the session before using device operations."],
            )

    def _require_serial(self) -> None:
        if not self._serial:
            raise GolemError(
                "device_not_launched",
                f"session '{self.name}' has no device serial (not launched)",
                hints=["Launch the session first, or use golem_create with launch enabled."],
            )

    @staticmethod
    def _validate_package(package: str) -> str:
        if not isinstance(package, str) or not _PACKAGE_RE.fullmatch(package):
            raise GolemError(
                "invalid_package",
                f"invalid Android package name: {package!r}",
                hints=["Use a package ID such as com.example.application."],
            )
        return package

    async def _u2_reconnect(self) -> None:
        """Reconnect u2 if the connection dropped."""
        import uiautomator2 as u2
        await asyncio.sleep(1)
        self._d = u2.connect(self._serial)
        self._d.settings["wait_timeout"] = 10.0
        self._d.settings["operation_delay"] = (0.1, 0.1)

    async def _u2_retry(self, fn, *args, **kwargs):
        """Call a u2 function with automatic reconnect on connection drop."""
        for attempt in range(3):
            try:
                return fn(*args, **kwargs)
            except (ConnectionError, OSError):
                if attempt == 2:
                    raise
                log.debug("u2 connection dropped, reconnecting (%d/3)...", attempt + 1)
                await self._u2_reconnect()

    # ── App lifecycle ──

    async def app_install(
        self,
        apk_path: str | list[str],
        *,
        bypass_low_target_sdk_block: bool = False,
        _policy_action: str = "app.install",
        _policy_actor: bool = False,
    ) -> dict:
        """Install an APK set with ABI checks and actionable diagnostics."""
        self._require_active()
        from golem.acquire import inspect_apk
        from golem.runner import run

        paths = [apk_path] if isinstance(apk_path, str) else list(apk_path)
        if not paths:
            raise GolemError("apk_set_empty", "at least one APK is required for installation")
        resolved = [str(Path(path).expanduser().resolve()) for path in paths]
        missing = [path for path in resolved if not Path(path).is_file()]
        if missing:
            raise GolemError("apk_missing", "one or more APK files do not exist", context={"missing": missing})

        artifacts = [inspect_apk(path) for path in resolved]
        bases = [item for item in artifacts if item.role == "base"]
        if len(paths) > 1 and len(bases) != 1:
            raise GolemError(
                "base_apk_ambiguous",
                f"split installation requires exactly one base APK; found {len(bases)}",
                context={"apks": [item.to_dict() for item in artifacts]},
            )
        package = (bases[0] if bases else artifacts[0]).package_name
        self._authorize(
            _policy_action,
            "local_write",
            package=None if _policy_actor else package,
            actor_package=package if _policy_actor else None,
        )

        abi_output = await self.shell(
            "getprop ro.product.cpu.abilist",
            _policy_classification="read",
            _policy_action="device.read",
        )
        device_abis = [abi.strip() for abi in abi_output.strip().split(",") if abi.strip()]
        packaged_abis = sorted({abi for item in artifacts for abi in item.native_abis})
        if packaged_abis and not set(packaged_abis).intersection(device_abis):
            raise GolemError(
                "abi_mismatch",
                "the downloaded APK set has no native ABI supported by this device",
                hints=[
                    f"Download a matching Play split; this device supports: {', '.join(device_abis)}.",
                    "For Golem's default emulator, use 'golem pull --arch x86_64'.",
                ],
                context={"device_abis": device_abis, "apk_abis": packaged_abis},
            )

        command = [
            "adb",
            "-s",
            self._serial,
            "install-multiple" if len(resolved) > 1 else "install",
        ]
        if bypass_low_target_sdk_block:
            command.append("--bypass-low-target-sdk-block")
        command.extend(["-r", *resolved])
        result = await run(command, check=False, timeout=300)
        combined = result.stdout + "\n" + result.stderr
        if result.returncode != 0 or "Failure [" in combined:
            raise _install_error(combined, command, result.returncode)

        package = bases[0].package_name if bases else artifacts[0].package_name
        if package:
            self._validate_package(package)
        installed_paths: list[str] = []
        if package:
            installed = await self.shell(
                f"pm path {package}",
                _policy_classification="read",
                _policy_action="device.read",
            )
            installed_paths = [
                line.removeprefix("package:").strip()
                for line in installed.splitlines()
                if line.startswith("package:")
            ]
        output = {
            "ok": True,
            "package_name": package,
            "apk_count": len(resolved),
            "device_abis": device_abis,
            "apk_abis": packaged_abis,
            "installed_paths": installed_paths,
            "bypassed_low_target_sdk_block": bypass_low_target_sdk_block,
        }
        log.info("installed %d APK(s) on '%s'", len(resolved), self.name)
        return output

    async def app_start(self, package: str, activity: str | None = None) -> dict:
        """Launch an app. Returns screen_state after launch."""
        self._require_active()
        package = self._validate_package(package)
        self._authorize("app.start", "local_write", package=package)
        if activity:
            self._d.app_start(package, activity)
        else:
            self._d.app_start(package)
        await asyncio.sleep(1)
        return await self.screen_state()

    async def app_stop(self, package: str) -> None:
        self._require_active()
        package = self._validate_package(package)
        self._authorize("app.stop", "local_write", package=package)
        self._d.app_stop(package)

    async def app_clear(self, package: str) -> None:
        self._require_active()
        package = self._validate_package(package)
        self._authorize("app.clear", "destructive", package=package)
        self._d.app_clear(package)

    async def app_runtime_info(self, package: str) -> dict:
        """Return bounded runtime facts needed before dynamic experiments."""
        self._require_active()
        package = self._validate_package(package)
        paths = await self.shell(
            f"pm path {package}", check=False,
            _policy_classification="read", _policy_action="device.read",
        )
        pid_text = await self.shell(
            f"pidof {package}", check=False,
            _policy_classification="read", _policy_action="device.read",
        )
        flags = await self.shell(
            f"dumpsys package {package} | grep -E 'versionName=|versionCode=|userId=|pkgFlags='",
            check=False,
            _policy_classification="read",
            _policy_action="device.read",
        )
        return {
            "package": package,
            "installed": any(line.startswith("package:") for line in paths.splitlines()),
            "paths": [line.removeprefix("package:") for line in paths.splitlines() if line.startswith("package:")],
            "pids": [int(pid) for pid in pid_text.split() if pid.isdigit()],
            "details": [line.strip() for line in flags.splitlines() if line.strip()][:50],
        }

    async def open_uri(self, uri: str) -> dict:
        """Open a URI through Android's VIEW intent and return launch diagnostics."""
        self._require_active()
        parsed = urlparse(uri)
        if not parsed.scheme or any(char in uri for char in ("\n", "\r", "\x00")):
            raise GolemError("invalid_uri", "a valid URI with a scheme is required")
        self._authorize("uri.open", "local_write", uri=uri)
        from golem.runner import run
        result = await run(
            ["adb", "-s", self._serial, "shell", "am", "start", "-W", "-a",
             "android.intent.action.VIEW", "-d", uri],
            check=False,
            timeout=30,
        )
        return {
            "ok": result.returncode == 0 and "Error:" not in result.stdout,
            "uri": uri,
            "stdout": result.stdout[-4000:],
            "stderr": result.stderr[-4000:],
            "screen_state": await self.screen_state(),
        }

    async def app_list(self) -> list[str]:
        self._require_active()
        result = await run(
            ["adb", "-s", self._serial, "shell", "pm", "list", "packages", "-3"],
            timeout=30,
            error_code="adb_app_list_failed",
            hints=["Run 'golem health' and verify the device is online."],
        )
        return [
            line.removeprefix("package:").strip()
            for line in result.stdout.splitlines()
            if line.strip()
        ]

    # ── UI automation ──

    async def observe(self, *, interactive_only: bool = True) -> list[Element]:
        """Dump the screen and return indexed interactive elements."""
        self._require_active()
        for attempt in range(3):
            try:
                xml = self._d.dump_hierarchy()
                elements = parse_hierarchy(xml, interactive_only=interactive_only)
                current = self._d.app_current()
                self.context.record_screen(
                    activity=current.get("activity", ""),
                    package=current.get("package", ""),
                    elements=elements,
                )
                return elements
            except (ConnectionError, OSError):
                if attempt == 2:
                    raise
                log.debug("u2 connection dropped in observe, reconnecting...")
                await self._u2_reconnect()

    async def observe_formatted(self) -> str:
        elements = await self.observe()
        return format_elements(elements)

    async def tap(self, target: int | str | Element, **kwargs) -> dict:
        """Tap an element by index, text, resourceId, or Element object.

        String targets auto-retry for up to tolerance_ms (default 5s) if the
        element isn't immediately visible. Index targets are instant (caller
        already observed). After tapping, returns the new screen_state.
        """
        self._require_active()
        current = self._d.app_current().get("package", "") or None
        self._authorize("ui.tap", "local_write", package=current)
        if isinstance(target, Element):
            x, y = target.center
            await self._u2_retry(self._d.click, x, y)
        elif isinstance(target, int):
            elements = await self.observe()
            if target < 0 or target >= len(elements):
                raise IndexError(f"element index {target} out of range (0..{len(elements)-1})")
            x, y = elements[target].center
            await self._u2_retry(self._d.click, x, y)
        elif isinstance(target, str):
            if target.startswith("id:"):
                await self._wait_and_tap_u2(
                    lambda: self._d(resourceId=target[3:]),
                    target, **kwargs)
            else:
                await self._wait_and_tap_u2(
                    lambda: self._d(text=target),
                    target, **kwargs)
        else:
            raise TypeError(f"unsupported target type: {type(target)}")

        await asyncio.sleep(0.5)
        self.context.record_action("tap", target=str(target))
        return await self.screen_state()

    async def _wait_and_tap_u2(self, selector_fn, target_desc: str, **kwargs) -> None:
        """Wait for a u2 selector to find an element, then tap it."""
        deadline = time.monotonic() + (self.tolerance_ms / 1000)
        last_err = None
        while True:
            try:
                sel = selector_fn()
                if sel.exists:
                    sel.click(**kwargs)
                    return
                last_err = None
            except (ConnectionError, OSError) as e:
                last_err = e
                await self._u2_reconnect()
            if time.monotonic() >= deadline:
                break
            await asyncio.sleep(0.3)
        if last_err:
            raise last_err
        raise LookupError(f"element '{target_desc}' not found within {self.tolerance_ms}ms")

    async def type_text(self, text: str, *, clear: bool = False) -> None:
        """Type text into the currently focused element."""
        self._require_active()
        current = self._d.app_current().get("package", "") or None
        self._authorize("ui.type", "local_write", package=current)
        focused = self._d(focused=True)
        if focused.exists:
            if clear:
                await self._u2_retry(focused.clear_text)
            await self._u2_retry(focused.set_text, text)
        else:
            if clear:
                await self._u2_retry(self._d.clear_text)
            await self._u2_retry(self._d.send_keys, text)
        self.context.record_action("type", text_length=len(text), clear=clear)

    async def fill(self, target: int | str | Element, text: str) -> None:
        """Tap a field then type text into it."""
        await self.tap(target)
        await asyncio.sleep(0.3)
        await self.type_text(text, clear=True)

    async def press(self, key: str) -> None:
        """Press a key: back, home, enter, recent, volume_up, volume_down, etc."""
        self._require_active()
        current = self._d.app_current().get("package", "") or None
        if key == "back" and current in _DISMISSIBLE_SYSTEM_UI_PACKAGES:
            self._authorize("ui.dismiss_system", "local_write")
        else:
            self._authorize("ui.press", "local_write", package=current)
        await self._u2_retry(self._d.press, key)
        self.context.record_action("press", key=key, package=current)

    async def swipe(self, direction: str = "up", *, scale: float = 0.6) -> None:
        """Swipe in a direction: up, down, left, right."""
        self._require_active()
        current = self._d.app_current().get("package", "") or None
        self._authorize("ui.swipe", "local_write", package=current)
        await self._u2_retry(self._d.swipe_ext, direction, scale=scale)
        self.context.record_action("swipe", direction=direction)

    async def scroll_to(self, text: str, *, max_swipes: int = 10) -> Element | None:
        """Scroll down until element with text is found."""
        self._require_active()
        for _ in range(max_swipes):
            elements = await self.observe()
            for el in elements:
                if text.lower() in el.text.lower() or text.lower() in el.content_desc.lower():
                    return el
            await self.swipe("up")
            await asyncio.sleep(0.5)
        return None

    # ── Screen state ──

    async def screen_state(self) -> dict:
        """Get current screen state — the Android equivalent of page_state()."""
        self._require_active()
        for attempt in range(3):
            try:
                current = self._d.app_current()
                info = self._d.info
                return {
                    "activity": current.get("activity", ""),
                    "package": current.get("package", ""),
                    "screen_size": (info.get("displayWidth", 0), info.get("displayHeight", 0)),
                    "orientation": _orientation_name(info.get("displayRotation", 0)),
                    "keyboard_shown": info.get("screenOn", False) and await self._keyboard_visible(),
                }
            except (ConnectionError, OSError):
                if attempt == 2:
                    raise
                log.debug("u2 connection dropped in screen_state, reconnecting...")
                await self._u2_reconnect()

    async def current_activity(self) -> str:
        self._require_active()
        return self._d.app_current().get("activity", "")

    async def current_package(self) -> str:
        self._require_active()
        return self._d.app_current().get("package", "")

    # ── Screenshots ──

    async def screenshot(self, path: str | None = None) -> bytes:
        """Take a screenshot. Returns PNG bytes. Optionally saves to path."""
        self._require_active()
        for attempt in range(3):
            try:
                img = self._d.screenshot()
                break
            except (ConnectionError, OSError):
                if attempt == 2:
                    raise
                log.debug("u2 connection dropped in screenshot, reconnecting...")
                await self._u2_reconnect()
        import io
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        png_bytes = buf.getvalue()
        if path:
            Path(path).write_bytes(png_bytes)
            log.info("screenshot saved to %s", path)
        return png_bytes

    # ── Shell ──

    async def shell(
        self,
        cmd: str,
        *,
        check: bool = True,
        timeout: float = 60,
        _policy_classification: str = "high_risk",
        _policy_action: str = "device.shell",
    ) -> str:
        """Run a shell command on the device."""
        self._require_active()
        self._authorize(
            _policy_action,
            _policy_classification,
            raw_capability="shell" if _policy_action == "device.shell" else None,
        )
        from golem.runner import run
        result = await run(
            ["adb", "-s", self._serial, "shell", cmd],
            check=check,
            timeout=timeout,
            error_code="adb_shell_failed",
            hints=["Run 'golem health' and verify the device is online."],
        )
        return result.stdout

    async def logcat(self, *, package: str | None = None, lines: int = 500, clear: bool = False) -> dict:
        """Clear or dump a bounded logcat window, optionally limited to an app PID."""
        self._require_active()
        if package:
            package = self._validate_package(package)
        from golem.runner import run
        if clear:
            await run(["adb", "-s", self._serial, "logcat", "-c"], timeout=15)
            return {"ok": True, "cleared": True}
        lines = max(1, min(lines, 5000))
        command = ["adb", "-s", self._serial, "logcat", "-d", "-t", str(lines)]
        pids: list[int] = []
        if package:
            pid_text = await self.shell(
                f"pidof {package}", check=False,
                _policy_classification="read", _policy_action="device.read",
            )
            pids = [int(pid) for pid in pid_text.split() if pid.isdigit()]
            if len(pids) == 1:
                command.extend(["--pid", str(pids[0])])
        result = await run(command, timeout=30)
        log_lines = result.stdout.splitlines()
        if package and len(pids) != 1:
            log_lines = [line for line in log_lines if package in line]
        return {
            "ok": True,
            "package": package,
            "pids": pids,
            "line_count": len(log_lines),
            "lines": log_lines[-lines:],
        }

    async def checkpoint(self, action: str, name: str) -> dict:
        """Save or restore an AVD snapshot as a reproducible experiment boundary."""
        self._require_active()
        if action not in {"save", "load"}:
            raise GolemError("invalid_checkpoint_action", "checkpoint action must be save or load")
        self._authorize(
            f"checkpoint.{action}",
            "local_write" if action == "save" else "destructive",
        )
        method = getattr(self.device, f"snapshot_{action}", None)
        if method is None:
            raise GolemError(
                "checkpoint_unsupported",
                "this device backend does not support whole-device checkpoints",
                hints=["Use an AVD session, or reset only app data with app_clear()."],
            )
        if action == "load" and self._frida:
            await self._frida.detach()
        await method(name)
        if action == "load":
            await self._u2_reconnect()
        return {"ok": True, "action": action, "name": name, "serial": self._serial}

    async def push(self, local: str, remote: str) -> None:
        self._require_active()
        local_path = str(Path(local).expanduser().resolve())
        self._authorize(
            "device.push",
            "local_write",
            local_path=local_path,
            device_path=remote,
        )
        await run(
            ["adb", "-s", self._serial, "push", local_path, remote],
            timeout=120,
            error_code="adb_push_failed",
            hints=["Check the local path and device storage permissions."],
        )

    async def pull(self, remote: str, local: str) -> None:
        self._require_active()
        local_path = str(Path(local).expanduser().resolve())
        self._authorize(
            "device.pull",
            "read",
            local_path=local_path,
            device_path=remote,
        )
        await run(
            ["adb", "-s", self._serial, "pull", remote, local_path],
            timeout=120,
            error_code="adb_pull_failed",
            hints=["Check the remote path and local destination permissions."],
        )

    async def ipc_probe(
        self,
        request,
        *,
        timeout: float = 15,
        capture_evidence: bool = True,
        experiment_id: str | None = None,
    ) -> dict:
        """Run one typed cross-UID IPC experiment through the probe fixture."""
        from golem.ipc import IPCProbeRequest, invoke_ipc_probe

        if isinstance(request, dict):
            request = IPCProbeRequest.from_dict(request)
        if not isinstance(request, IPCProbeRequest):
            raise GolemError(
                "ipc_request_invalid",
                "request must be an IPCProbeRequest or a validated request object",
            )
        return await invoke_ipc_probe(
            self,
            request,
            timeout=timeout,
            capture_evidence=capture_evidence,
            experiment_id=experiment_id,
        )

    async def api_diff(
        self,
        plan,
        *,
        state_probe=None,
        state_controller=None,
        capture_evidence: bool = True,
        experiment_id: str | None = None,
        environ=None,
    ) -> dict:
        """Run a policy-gated local API differential without requiring a device."""
        from golem.api_diff import run_api_differential

        return await run_api_differential(
            plan,
            session_name=self.name,
            policy_gate=self.policy,
            evidence_store=self.evidence,
            experiment_store=self.experiments,
            state_probe=state_probe,
            state_controller=state_controller,
            capture_evidence=capture_evidence,
            experiment_id=experiment_id,
            environ=environ,
        )

    # ── Waits ──

    async def wait_activity(self, activity: str, *, timeout: float = 10) -> bool:
        """Wait until a specific activity is in the foreground."""
        self._require_active()
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            current = self._d.app_current().get("activity", "")
            if activity in current:
                return True
            await asyncio.sleep(0.5)
        return False

    async def wait_element(self, *, text: str | None = None, resource_id: str | None = None,
                           timeout: float = 10) -> Element | None:
        """Wait for an element to appear on screen."""
        self._require_active()
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            elements = await self.observe(interactive_only=False)
            for el in elements:
                if text and text.lower() in el.text.lower():
                    return el
                if resource_id and resource_id in el.resource_id:
                    return el
            await asyncio.sleep(0.5)
        return None

    async def wait_gone(self, *, text: str | None = None, timeout: float = 10) -> bool:
        """Wait for an element to disappear."""
        self._require_active()
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            elements = await self.observe(interactive_only=False)
            found = False
            for el in elements:
                if text and text.lower() in el.text.lower():
                    found = True
                    break
            if not found:
                return True
            await asyncio.sleep(0.5)
        return False

    # ── Evidence capture ──

    async def capture_screenshot_evidence(self, description: str = "") -> str:
        """Take a screenshot and store it as evidence. Returns evidence ID."""
        png = await self.screenshot()
        item = self.evidence.capture_screenshot(png, description)
        return item.id

    async def capture_observe_evidence(self, description: str = "") -> str:
        """Capture current UI hierarchy as evidence. Returns evidence ID."""
        elements = await self.observe(interactive_only=False)
        text = format_elements(elements)
        item = self.evidence.capture_observe(text, description)
        return item.id

    async def observe_diff(self) -> ScreenDiff | None:
        """Run observe() and return what changed since the last observation."""
        await self.observe()
        if len(self.context._history) < 2:
            return None
        prev = self.context._history[-2]
        curr = self.context._history[-1]
        old_texts = prev.element_texts()
        new_texts = curr.element_texts()
        return ScreenDiff(
            timestamp=curr.timestamp,
            activity_changed=prev.activity != curr.activity,
            old_activity=prev.activity,
            new_activity=curr.activity,
            added_elements=[e for e in curr.elements if e.text and e.text not in old_texts],
            removed_texts=old_texts - new_texts,
            added_texts=new_texts - old_texts,
            element_count_delta=curr.element_count - prev.element_count,
        )

    # ── Frida instrumentation ──

    async def _package_for_pid(self, pid: int) -> str:
        if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
            raise GolemError("invalid_pid", f"invalid process ID: {pid!r}")
        result = await run(
            ["adb", "-s", self._serial, "shell", "ps", "-A", "-o", "PID,NAME"],
            check=False,
            timeout=15,
        )
        for line in result.stdout.splitlines():
            parts = line.split(None, 1)
            if len(parts) == 2 and parts[0].isdigit() and int(parts[0]) == pid:
                package = parts[1].split(":", 1)[0]
                try:
                    return self._validate_package(package)
                except GolemError:
                    break
        raise GolemError(
            "frida_pid_package_unresolved",
            f"cannot resolve PID {pid} to an Android package",
            hints=["Attach by package name, or refresh the process list and retry."],
            context={"pid": pid},
        )

    async def frida_attach(self, target: str | int) -> None:
        """Attach Frida to a running process."""
        self._require_active()
        target_package = (
            self._validate_package(target)
            if isinstance(target, str)
            else await self._package_for_pid(target)
        )
        self._authorize(
            "instrument.attach",
            "local_write",
            package=target_package,
        )
        from golem.frida_bridge import FridaBridge
        if not hasattr(self, "_frida") or self._frida is None:
            self._frida = FridaBridge(self._serial, session_name=self.name)
        await self._frida.ensure_server()
        await self._frida.attach(target, package_hint=target_package)
        self._instrument_package = target_package

    async def frida_spawn(self, package: str) -> int:
        """Spawn an app under Frida (paused for early hook)."""
        self._require_active()
        package = self._validate_package(package)
        self._authorize("instrument.spawn", "local_write", package=package)
        from golem.frida_bridge import FridaBridge
        if not hasattr(self, "_frida") or self._frida is None:
            self._frida = FridaBridge(self._serial, session_name=self.name)
        await self._frida.ensure_server()
        pid = await self._frida.spawn(package)
        self._instrument_package = package
        return pid

    async def frida_instrument(
        self,
        package: str,
        *script_names: str,
        spawn: bool = True,
    ) -> dict:
        """Atomically spawn/attach, load scripts, and resume when appropriate."""
        self._require_active()
        package = self._validate_package(package)
        self._authorize("instrument.run", "local_write", package=package)
        for script_name in script_names:
            self._authorize(
                f"instrument.load.{script_name}", "local_write", package=package
            )
        from golem.frida_bridge import FridaBridge
        if not script_names:
            raise GolemError("frida_scripts_empty", "at least one Frida script is required")
        if self._frida is None:
            self._frida = FridaBridge(self._serial, session_name=self.name)
        await self._frida.ensure_server()

        pid = None
        if spawn:
            await self.app_stop(package)
            pid = await self._frida.spawn(package)
            try:
                await self._frida.load_scripts(*script_names)
            except BaseException:
                self._frida.resume(pid)
                await self._frida.detach()
                raise
            self._frida.resume(pid)
            self._instrument_package = package
        else:
            await self._frida.attach(package, package_hint=package)
            await self._frida.load_scripts(*script_names)
            self._instrument_package = package
        return {
            "ok": True,
            "package": package,
            "pid": pid,
            "mode": "spawn" if spawn else "attach",
            "scripts": list(script_names),
        }

    def frida_resume(self, pid: int) -> None:
        """Resume a Frida-spawned process."""
        if hasattr(self, "_frida") and self._frida:
            self._frida.resume(pid)

    async def frida_load(self, *script_names: str):
        """Load Frida scripts by name (from scripts/ dir)."""
        if not hasattr(self, "_frida") or not self._frida or not self._frida.is_attached:
            raise RuntimeError("frida not attached — call frida_attach() first")
        for script_name in script_names:
            self._authorize(
                f"instrument.load.{script_name}",
                "local_write",
                package=self._instrument_package,
            )
        return await self._frida.load_scripts(*script_names)

    async def frida_run(self, js: str):
        """Run a one-off Frida snippet."""
        if not hasattr(self, "_frida") or not self._frida or not self._frida.is_attached:
            raise RuntimeError("frida not attached — call frida_attach() first")
        self._authorize(
            "instrument.raw",
            "high_risk",
            package=self._instrument_package,
            raw_capability="frida",
        )
        return await self._frida.run_snippet(js)

    async def frida_messages(
        self, script: str | None = None, *, clear: bool = False
    ) -> list[dict]:
        """Get Frida messages, optionally filtered and cleared after reading."""
        if not hasattr(self, "_frida") or not self._frida:
            return []
        messages = list(self._frida.get_messages(script))
        if clear:
            self._frida.clear_messages(script)
        return messages

    def frida_message_stats(self) -> dict:
        if not self._frida:
            return {"retained": 0, "dropped": 0, "capacity": 0, "scripts": {}}
        return self._frida.message_stats

    async def frida_processes(self) -> list[dict]:
        """List processes visible to Frida on this device."""
        self._require_active()
        from golem.frida_bridge import FridaBridge
        if self._frida is None:
            self._frida = FridaBridge(self._serial, session_name=self.name)
        await self._frida.ensure_server()
        return await self._frida.list_processes()

    async def frida_detach(self) -> None:
        """Detach Frida from the current process."""
        if hasattr(self, "_frida") and self._frida:
            await self._frida.detach()
        self._instrument_package = None

    @staticmethod
    def frida_scripts_available() -> list[str]:
        """List available Frida scripts."""
        from golem.frida_bridge import FridaBridge
        return FridaBridge.available_scripts()

    # ── Proxy / cert ──

    async def proxy_install_cert(self, cert_path: Path | None = None) -> str:
        """Install CA cert into the system trust store (requires root).

        Returns "apex", "remount", or "legacy" indicating which method was used.
        """
        self._require_serial()
        self._authorize("proxy.install_ca", "high_risk")
        from golem.proxy import install_ca_cert
        return await install_ca_cert(self._serial, cert_path)

    async def proxy_configure(self, host: str = "10.0.2.2", port: int = 8082) -> None:
        """Set device HTTP proxy to point at mitmproxy."""
        self._require_serial()
        self._authorize("proxy.configure", "local_write", host=host)
        from golem.proxy import configure_proxy
        await configure_proxy(self._serial, host, port)

    async def proxy_clear(self) -> None:
        """Remove proxy configuration from device."""
        self._require_serial()
        self._authorize("proxy.clear", "local_write")
        from golem.proxy import clear_proxy
        await clear_proxy(self._serial)

    # ── Internals ──

    async def _keyboard_visible(self) -> bool:
        try:
            result = await run(
                ["adb", "-s", self._serial, "shell", "dumpsys", "input_method"],
                check=False,
                timeout=5,
            )
            return "mInputShown=true" in result.stdout
        except GolemError:
            return False

    def _save_meta(self) -> None:
        meta = {
            "name": self.name,
            "state": self._state.value,
            "serial": self._serial,
            "backend": type(self.device).__name__,
            "device_spec": self.device_spec,
        }
        meta_path = self._profile_dir / "golem_meta.json"
        self._profile_dir.mkdir(parents=True, exist_ok=True)
        meta_path.write_text(json.dumps(meta, indent=2))

    @classmethod
    def from_profile_dir(cls, path: Path, device: Device) -> Session:
        meta_path = path / "golem_meta.json"
        if not meta_path.exists():
            raise FileNotFoundError(f"no golem_meta.json in {path}")
        meta = json.loads(meta_path.read_text())
        session = cls(meta["name"], device, profile_dir=path,
                      device_spec=meta.get("device_spec", "avd"))
        session._state = State(meta.get("state", "hibernated"))
        session._serial = meta.get("serial")
        return session


def _orientation_name(rotation: int) -> str:
    return {0: "natural", 1: "left", 2: "upsidedown", 3: "right"}.get(rotation, "unknown")


def _install_error(output: str, command: list[str], returncode: int) -> CommandError:
    known = {
        "INSTALL_FAILED_NO_MATCHING_ABIS": "Download APK splits matching the device ABI.",
        "INSTALL_FAILED_MISSING_SPLIT": "Install the base and every required config/feature split together.",
        "INSTALL_FAILED_VERSION_DOWNGRADE": "Use the same/newer version or explicitly remove the installed app after preserving its state.",
        "INSTALL_FAILED_UPDATE_INCOMPATIBLE": "The installed app has a different signing certificate; preserve evidence, then remove it explicitly if safe.",
        "INSTALL_FAILED_INSUFFICIENT_STORAGE": "Free emulator storage or create a fresh session.",
        "INSTALL_FAILED_USER_RESTRICTED": "Unlock the device and check package-install restrictions.",
        "INSTALL_FAILED_DEPRECATED_SDK_VERSION": "For an authorized disposable legacy-app lab, retry with --bypass-low-target-sdk-block.",
    }
    hints = [hint for marker, hint in known.items() if marker in output]
    if not hints:
        hints = ["Run 'golem doctor --profile install' and inspect the captured installer output."]
    return CommandError(
        "apk_install_failed",
        "Android rejected the APK installation",
        command=command,
        returncode=returncode,
        stdout=output,
        hints=hints,
    )
