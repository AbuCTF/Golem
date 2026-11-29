"""Session — the core abstraction. One named testing context for one app on one device.

Mirrors Hutch's Session: named, stateful (ACTIVE/PAUSED/HIBERNATED), owns all
device interaction through uiautomator2 + ADB.
"""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import logging
import mimetypes
import re
import shlex
import threading
import time
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlparse, urlsplit, urlunsplit

from PIL import Image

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
_FIXTURE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,126}$")
_COORD_TAP_RE = re.compile(r"^xy:(\d+),(\d+)$")
_ADB_TEXT_LIMIT = 4096
_DISMISSIBLE_SYSTEM_UI_PACKAGES = {
    "com.android.documentsui",
    "com.android.intentresolver",
    "com.android.permissioncontroller",
    "com.android.systemui",
    "com.google.android.documentsui",
    "com.google.android.permissioncontroller",
}


def _redact_uri(uri: str) -> str:
    parts = urlsplit(uri)
    query = urlencode([
        (key, "[REDACTED]") for key, _ in parse_qsl(parts.query, keep_blank_values=True)
    ])
    fragment = "[REDACTED]" if parts.fragment else ""
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, fragment))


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
    U2_CALL_TIMEOUT_SECONDS = 15
    UI_BOOT_TIMEOUT_SECONDS = 120
    UI_BOOT_POLL_SECONDS = 1
    U2_RECOVERY_TIMEOUT_SECONDS = 25
    SCREENSHOT_TIMEOUT_SECONDS = 30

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
        await self._wait_android_boot()

        import uiautomator2 as u2
        self._d = u2.connect(self._serial)
        self._configure_u2()
        try:
            _ = await self._u2_retry(lambda: self._d.info, _operation="session launch")
        except BaseException:
            self._d = None
            raise

        self._state = State.ACTIVE
        self._save_meta()
        await self._apply_device_fixes()
        log.info("session '%s' launched on %s", self.name, self._serial)

    async def _wait_android_boot(self) -> None:
        deadline = time.monotonic() + self.UI_BOOT_TIMEOUT_SECONDS
        last_state = ""
        last_boot = ""
        while time.monotonic() < deadline:
            try:
                state = await run(
                    ["adb", "-s", self._serial, "get-state"],
                    check=False,
                    timeout=10,
                )
                boot = await run(
                    ["adb", "-s", self._serial, "shell", "getprop", "sys.boot_completed"],
                    check=False,
                    timeout=10,
                )
                last_state = state.stdout.strip()
                last_boot = boot.stdout.strip()
                if state.returncode == 0 and last_state == "device" and last_boot == "1":
                    return
            except GolemError as exc:
                last_state = exc.code
            await asyncio.sleep(self.UI_BOOT_POLL_SECONDS)
        raise GolemError(
            "android_boot_timeout",
            f"Android device {self._serial} did not become UI-ready within "
            f"{self.UI_BOOT_TIMEOUT_SECONDS}s",
            hints=[
                "Wait for the emulator to finish booting, then retry the UI operation.",
                "Cold-boot the emulator if sys.boot_completed remains unset.",
            ],
            context={
                "serial": self._serial,
                "adb_state": last_state,
                "sys_boot_completed": last_boot,
            },
        )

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

    def _configure_u2(self) -> None:
        if self._d is None:
            return
        self._d.settings["wait_timeout"] = 10.0
        self._d.settings["operation_delay"] = (0.1, 0.1)

    async def _u2_reconnect(self, *, delay: float = 1) -> None:
        import uiautomator2 as u2
        if delay:
            await asyncio.sleep(delay)
        self._d = await self._run_blocking(
            lambda: u2.connect(self._serial),
            timeout=self.U2_RECOVERY_TIMEOUT_SECONDS,
        )
        self._configure_u2()

    @staticmethod
    def _recoverable_u2_error(exc: BaseException) -> bool:
        if isinstance(exc, (ConnectionError, OSError, asyncio.TimeoutError)):
            return True
        try:
            from uiautomator2 import exceptions as u2_errors
        except ImportError:
            return False
        recoverable = (
            u2_errors.ConnectError,
            u2_errors.HTTPError,
            u2_errors.LaunchUiAutomationError,
            u2_errors.UiAutomationNotConnectedError,
        )
        if isinstance(exc, recoverable):
            return True
        if not isinstance(exc, u2_errors.RPCUnknownError):
            return False
        message = str(exc).lower()
        return any(marker in message for marker in (
            "uiautomation",
            "nullpointerexception",
            "not connected",
            "server quit",
        ))

    async def _run_blocking(self, fn, *args, timeout: float, **kwargs):
        loop = asyncio.get_running_loop()
        result = loop.create_future()

        def finish(value=None, error=None):
            if result.done():
                return
            if error is not None:
                result.set_exception(error)
            else:
                result.set_result(value)

        def invoke():
            try:
                value = fn(*args, **kwargs)
            except BaseException as exc:
                try:
                    loop.call_soon_threadsafe(finish, None, exc)
                except RuntimeError:
                    pass
            else:
                try:
                    loop.call_soon_threadsafe(finish, value, None)
                except RuntimeError:
                    pass

        threading.Thread(target=invoke, daemon=True).start()
        return await asyncio.wait_for(result, timeout=timeout)

    async def _stop_u2_server(self) -> None:
        if self._d is not None:
            stop = getattr(self._d, "stop_uiautomator", None)
            if stop is not None:
                try:
                    await self._run_blocking(stop, wait=False, timeout=5)
                except Exception as exc:
                    log.debug("u2 stop failed during recovery: %s", type(exc).__name__)
        await run(
            ["adb", "-s", self._serial, "shell", "pkill", "-f", "com.wetest.uia2.Main"],
            check=False,
            timeout=10,
        )

    async def _recover_u2(self) -> None:
        if not self._serial:
            raise GolemError(
                "ui_automation_recovery_failed",
                "cannot recover Android UI automation without a device serial",
            )
        try:
            await self._stop_u2_server()
            await self._u2_reconnect(delay=0)
            start = getattr(self._d, "start_uiautomator", None)
            if start is not None:
                await self._run_blocking(
                    start,
                    timeout=self.U2_RECOVERY_TIMEOUT_SECONDS,
                )
        except Exception as exc:
            raise GolemError(
                "ui_automation_recovery_failed",
                f"could not restart Android UI automation on {self._serial}",
                hints=[
                    "Check for a System UI or application ANR and retry.",
                    "Cold-boot the emulator if the automation server cannot restart.",
                ],
                context={
                    "serial": self._serial,
                    "cause": type(exc).__name__,
                    "cause_code": exc.code if isinstance(exc, GolemError) else None,
                },
            ) from exc

    async def _u2_retry(self, fn, *args, _operation: str | None = None, **kwargs):
        """Call uiautomator2 once, restart a stale server, and retry once."""
        operation = _operation or getattr(fn, "__name__", "UI operation")
        recovered = False
        for attempt in range(2):
            try:
                return await self._run_blocking(
                    fn,
                    *args,
                    timeout=self.U2_CALL_TIMEOUT_SECONDS,
                    **kwargs,
                )
            except Exception as exc:
                if not self._recoverable_u2_error(exc):
                    raise
                if attempt == 0 and self._serial:
                    log.warning("%s failed; restarting UI automation once", operation)
                    await self._recover_u2()
                    recovered = True
                    continue
                code = "ui_call_timeout" if isinstance(exc, asyncio.TimeoutError) else "ui_automation_unavailable"
                suffix = " after one recovery attempt" if recovered else ""
                raise GolemError(
                    code,
                    f"Android UI automation failed during {operation}{suffix}",
                    hints=[
                        "Check for a System UI or application ANR and retry.",
                        "Cold-boot the emulator if observe and screenshot both fail.",
                    ],
                    context={
                        "serial": self._serial,
                        "operation": operation,
                        "cause": type(exc).__name__,
                        "recovery_attempted": recovered,
                    },
                ) from exc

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
        command = " ".join([
            "am start -W -a android.intent.action.VIEW -d",
            shlex.quote(uri),
        ])
        result = await run(
            ["adb", "-s", self._serial, "shell", command],
            check=False,
            timeout=30,
        )
        redacted_uri = _redact_uri(uri)
        return {
            "ok": result.returncode == 0 and "Error:" not in result.stdout,
            "uri": redacted_uri,
            "stdout": result.stdout.replace(uri, redacted_uri)[-4000:],
            "stderr": result.stderr.replace(uri, redacted_uri)[-4000:],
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
                xml = await self._u2_retry(self._d.dump_hierarchy)
                elements = parse_hierarchy(xml, interactive_only=interactive_only)
                current = await self._u2_retry(self._d.app_current)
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
        current = (await self._u2_retry(self._d.app_current)).get("package", "") or None
        self._authorize_ui("ui.tap", current)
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
            coordinate = _COORD_TAP_RE.fullmatch(target)
            if coordinate:
                x, y = (int(value) for value in coordinate.groups())
                info = await self._u2_retry(lambda: self._d.info)
                width = int(info.get("displayWidth", 0))
                height = int(info.get("displayHeight", 0))
                if not (0 <= x < width and 0 <= y < height):
                    raise GolemError(
                        "tap_coordinates_out_of_bounds",
                        f"tap coordinates ({x}, {y}) are outside {width}x{height}",
                        hints=["Run 'golem screen' or 'golem observe --json' for current bounds."],
                    )
                await self._u2_retry(self._d.click, x, y)
            elif target.startswith("id:"):
                await self._wait_and_tap_u2(
                    lambda: self._d(resourceId=target[3:]),
                    target, **kwargs)
            else:
                await self._wait_and_tap_label(target, **kwargs)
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
                if await self._u2_retry(lambda: sel.exists):
                    await self._tap_selector(sel, **kwargs)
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

    async def _wait_and_tap_label(self, label: str, **kwargs) -> None:
        deadline = time.monotonic() + (self.tolerance_ms / 1000)
        while True:
            for selector in (self._d(text=label), self._d(description=label)):
                if await self._u2_retry(lambda item=selector: item.exists):
                    await self._tap_selector(selector, **kwargs)
                    return
            if time.monotonic() >= deadline:
                break
            await asyncio.sleep(0.3)
        raise LookupError(f"element '{label}' not found within {self.tolerance_ms}ms")

    async def _tap_selector(self, selector, **kwargs) -> None:
        info = await self._u2_retry(lambda: selector.info)
        bounds = info.get("bounds", {})
        if all(key in bounds for key in ("left", "top", "right", "bottom")):
            x = (int(bounds["left"]) + int(bounds["right"])) // 2
            y = (int(bounds["top"]) + int(bounds["bottom"])) // 2
            await self._u2_retry(self._d.click, x, y)
            return
        await self._u2_retry(selector.click, **kwargs)

    async def type_text(self, text: str, *, clear: bool = False) -> None:
        """Type text into the currently focused element."""
        self._require_active()
        current = (await self._u2_retry(self._d.app_current)).get("package", "") or None
        self._authorize_ui("ui.type", current)
        try:
            focused = self._d(focused=True)
            if await self._u2_retry(lambda: focused.exists):
                if clear:
                    await self._u2_retry(focused.clear_text)
                await self._u2_retry(focused.set_text, text)
            else:
                if clear:
                    await self._u2_retry(self._d.clear_text)
                await self._u2_retry(self._d.send_keys, text)
        except GolemError as exc:
            if exc.code != "ui_call_timeout":
                raise
            await self._adb_input_text(text, clear=clear)
        self.context.record_action("type", text_length=len(text), clear=clear)

    async def _adb_input_text(self, text: str, *, clear: bool) -> None:
        if len(text) > _ADB_TEXT_LIMIT:
            raise GolemError(
                "ui_text_too_long",
                f"ADB text fallback is limited to {_ADB_TEXT_LIMIT} characters",
            )

        commands = []
        if clear:
            commands.extend([
                "input keycombination 113 29",
                "input keyevent 67",
            ])
        encoded = text.replace(" ", "%s")
        commands.append(f"input text {shlex.quote(encoded)}")
        payload = " && ".join(commands) + "\nexit\n"

        proc = await asyncio.create_subprocess_exec(
            "adb", "-s", self._serial, "shell",
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(payload.encode()), timeout=30,
            )
        except asyncio.TimeoutError as exc:
            proc.kill()
            await proc.communicate()
            raise GolemError(
                "adb_input_timeout",
                "Android text input fallback did not finish within 30s",
            ) from exc
        if proc.returncode:
            raise GolemError(
                "adb_input_failed",
                "Android text input fallback failed",
                context={
                    "returncode": proc.returncode,
                    "stdout": stdout.decode(errors="replace")[-1000:],
                    "stderr": stderr.decode(errors="replace")[-1000:],
                },
            )

    async def fill(self, target: int | str | Element, text: str) -> None:
        """Tap a field then type text into it."""
        await self.tap(target)
        await asyncio.sleep(0.3)
        await self.type_text(text, clear=True)

    async def press(self, key: str) -> None:
        """Press a key: back, home, enter, recent, volume_up, volume_down, etc."""
        self._require_active()
        current = (await self._u2_retry(self._d.app_current)).get("package", "") or None
        if key == "back" and current in _DISMISSIBLE_SYSTEM_UI_PACKAGES:
            self._authorize("ui.dismiss_system", "local_write")
        else:
            self._authorize_ui("ui.press", current)
        await self._u2_retry(self._d.press, key)
        self.context.record_action("press", key=key, package=current)

    async def swipe(self, direction: str = "up", *, scale: float = 0.6) -> None:
        """Swipe in a direction: up, down, left, right."""
        self._require_active()
        current = (await self._u2_retry(self._d.app_current)).get("package", "") or None
        self._authorize_ui("ui.swipe", current)
        await self._u2_retry(self._d.swipe_ext, direction, scale=scale)
        self.context.record_action("swipe", direction=direction)

    def _authorize_ui(self, action: str, package: str | None) -> None:
        if package in _DISMISSIBLE_SYSTEM_UI_PACKAGES:
            self._authorize("ui.system", "local_write", actor_package=package)
            return
        try:
            self._authorize(action, "local_write", package=package)
        except GolemError as exc:
            if exc.code != "policy_denied" or exc.context.get("reason") != "package_out_of_scope":
                raise
            self._authorize("ui.system", "local_write", actor_package=package)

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
                current = await self._u2_retry(self._d.app_current)
                info = await self._u2_retry(lambda: self._d.info)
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
        return (await self._u2_retry(self._d.app_current)).get("activity", "")

    async def current_package(self) -> str:
        self._require_active()
        return (await self._u2_retry(self._d.app_current)).get("package", "")

    # ── Screenshots ──

    @staticmethod
    def _valid_png(payload: bytes) -> bool:
        if len(payload) < 32 or not payload.startswith(b"\x89PNG\r\n\x1a\n"):
            return False
        try:
            with Image.open(io.BytesIO(payload)) as image:
                if image.format != "PNG" or image.width < 1 or image.height < 1:
                    return False
                image.verify()
        except (OSError, ValueError):
            return False
        return True

    async def _adb_screenshot(self) -> bytes:
        proc = await asyncio.create_subprocess_exec(
            "adb", "-s", self._serial, "exec-out", "screencap", "-p",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(), timeout=self.SCREENSHOT_TIMEOUT_SECONDS,
            )
        except asyncio.CancelledError:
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
                await asyncio.wait_for(proc.communicate(), timeout=3)
            except asyncio.TimeoutError:
                proc.kill()
                await proc.communicate()
            raise GolemError(
                "adb_screenshot_timeout",
                f"ADB screenshot did not finish within {self.SCREENSHOT_TIMEOUT_SECONDS}s",
                context={"serial": self._serial},
            ) from exc
        if proc.returncode:
            raise GolemError(
                "adb_screenshot_failed",
                "ADB screenshot failed",
                context={
                    "serial": self._serial,
                    "returncode": proc.returncode,
                    "stderr": stderr.decode(errors="replace")[-1000:],
                },
            )
        if not self._valid_png(stdout):
            raise GolemError(
                "adb_screenshot_invalid",
                "ADB returned an invalid PNG screenshot",
                context={"serial": self._serial, "byte_count": len(stdout)},
            )
        return stdout

    async def screenshot(self, path: str | None = None) -> bytes:
        """Take a screenshot. Returns PNG bytes. Optionally saves to path."""
        self._require_active()
        failures = []
        png_bytes = b""
        try:
            img = await self._u2_retry(self._d.screenshot, _operation="screenshot")
            buf = io.BytesIO()
            img.save(buf, format="PNG")
            png_bytes = buf.getvalue()
            if not self._valid_png(png_bytes):
                raise ValueError("uiautomator2 returned an invalid PNG")
        except Exception as exc:
            failures.append(f"uiautomator2:{type(exc).__name__}")
            log.warning("uiautomator2 screenshot failed; falling back to ADB")
            try:
                png_bytes = await self._adb_screenshot()
            except Exception as fallback_exc:
                failures.append(f"adb:{type(fallback_exc).__name__}")
                raise GolemError(
                    "screenshot_unavailable",
                    "could not capture a valid Android screenshot",
                    hints=[
                        "Check that the device is online and unlocked.",
                        "Cold-boot the emulator if both UI automation and ADB screencap fail.",
                    ],
                    context={"serial": self._serial, "failures": failures},
                ) from fallback_exc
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

    async def fixture_push(self, local_path: str, *, name: str | None = None) -> dict:
        self._require_active()
        source = Path(local_path).expanduser().resolve()
        if not source.is_file():
            raise GolemError("fixture_not_found", f"fixture file not found: {source}")
        size = source.stat().st_size
        if size > 64 * 1024 * 1024:
            raise GolemError(
                "fixture_too_large",
                "fixture files are limited to 64 MiB",
                context={"path": str(source), "size": size},
            )
        remote_name = name or source.name
        if not _FIXTURE_NAME_RE.fullmatch(remote_name):
            raise GolemError(
                "fixture_name_invalid",
                "fixture names may contain letters, digits, dots, dashes, and underscores",
            )
        device_path = f"/sdcard/Download/golem-{remote_name}"
        self._authorize(
            "fixture.write",
            "local_write",
            local_path=str(source),
            device_path=device_path,
        )
        await run(
            ["adb", "-s", self._serial, "push", str(source), device_path],
            timeout=120,
            error_code="fixture_push_failed",
        )
        return {
            "local_path": str(source),
            "device_path": device_path,
            "size": size,
            "sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
            "mime_type": mimetypes.guess_type(remote_name)[0] or "application/octet-stream",
        }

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
            current = (await self._u2_retry(self._d.app_current)).get("activity", "")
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

    async def _pid_for_package(self, package: str) -> int:
        package = self._validate_package(package)
        result = await run(
            ["adb", "-s", self._serial, "shell", "ps", "-A", "-o", "PID,NAME"],
            check=False,
            timeout=15,
        )
        secondary = None
        for line in result.stdout.splitlines():
            parts = line.split(None, 1)
            if len(parts) != 2 or not parts[0].isdigit():
                continue
            pid, name = int(parts[0]), parts[1]
            if name == package:
                return pid
            if secondary is None and name.startswith(f"{package}:"):
                secondary = pid
        if secondary is not None:
            return secondary
        raise GolemError(
            "frida_package_pid_unresolved",
            f"cannot find a running process for {package}",
            hints=["Launch the package first, or use spawn instrumentation."],
            context={"package": package},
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
        attach_target = target if isinstance(target, int) else await self._pid_for_package(target_package)
        await self._frida.attach(attach_target, package_hint=target_package)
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
            pid = await self._pid_for_package(package)
            await self._frida.attach(pid, package_hint=package)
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
