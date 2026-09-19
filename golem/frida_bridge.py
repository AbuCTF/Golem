"""Frida bridge — manages Frida sessions, script injection, and message routing.

Handles Frida server lifecycle on the device, script loading from the scripts/
directory, and routes Frida messages back to the session for storage/analysis.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import lzma
import urllib.error
import urllib.request
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from golem import config
from golem.errors import GolemError
from golem.events import new_correlation_id, runtime_event
from golem.runner import run

log = logging.getLogger(__name__)

FRIDA_SERVER_PATH = "/data/local/tmp/frida-server"
FRIDA_SERVER_NAME = "frida-server"
_BRIDGE_BUILD_LOCK = asyncio.Lock()


@dataclass
class ScriptHandle:
    name: str
    script: Any
    messages: deque[dict] = field(default_factory=lambda: deque(maxlen=5000))
    errors: deque[dict] = field(default_factory=lambda: deque(maxlen=100))
    active: bool = True
    degraded: bool = False
    dropped_messages: int = 0


class FridaBridge:
    """Manages Frida instrumentation for a device session."""

    def __init__(
        self,
        serial: str,
        *,
        session_name: str | None = None,
        on_message: Callable | None = None,
    ):
        self._serial = serial
        self._session_name = session_name
        self._device = None
        self._session = None
        self._scripts: dict[str, ScriptHandle] = {}
        self._on_message = on_message or self._default_on_message
        self._message_log: deque[dict] = deque(maxlen=10000)
        self._dropped_messages = 0
        self._detached_reason: str | None = None
        self._target_package: str | None = None
        self._target_pid: int | None = None
        self._correlation_id: str | None = None

    async def connect(self) -> None:
        """Connect to Frida on the device."""
        import frida
        try:
            self._device = frida.get_device(self._serial)
        except frida.InvalidArgumentError:
            self._device = frida.get_usb_device()
        log.info("frida connected to %s", self._serial)

    async def ensure_server(self) -> None:
        """Ensure frida-server is running on the device. Auto-downloads if missing."""
        process = await run(
            ["adb", "-s", self._serial, "shell", "pidof", FRIDA_SERVER_NAME],
            check=False,
            timeout=10,
        )
        if process.stdout.strip():
            log.debug("frida-server already running")
            return

        check = await run(
            ["adb", "-s", self._serial, "shell", "test", "-x", FRIDA_SERVER_PATH],
            check=False,
            timeout=10,
        )
        if check.returncode != 0:
            await self._auto_download_server()

        uid = await run(
            ["adb", "-s", self._serial, "shell", "id", "-u"],
            check=False,
            timeout=10,
        )
        if uid.stdout.strip() != "0":
            await run(
                ["adb", "-s", self._serial, "root"],
                check=False,
                timeout=15,
            )
            await run(
                ["adb", "-s", self._serial, "wait-for-device"],
                check=False,
                timeout=30,
            )
            uid = await run(
                ["adb", "-s", self._serial, "shell", "id", "-u"],
                check=False,
                timeout=10,
            )
        if uid.stdout.strip() == "0":
            launch = f"{FRIDA_SERVER_PATH} -D >/dev/null 2>&1 &"
        else:
            aosp_root = await run(
                ["adb", "-s", self._serial, "shell", "su", "0", "id", "-u"],
                check=False,
                timeout=10,
            )
            magisk_root = await run(
                ["adb", "-s", self._serial, "shell", "su", "-c", "id -u"],
                check=False,
                timeout=10,
            )
            if aosp_root.stdout.strip() == "0":
                launch = f"su 0 {FRIDA_SERVER_PATH} -D >/dev/null 2>&1 &"
            elif magisk_root.stdout.strip() == "0":
                launch = f"su -c '{FRIDA_SERVER_PATH} -D >/dev/null 2>&1 &'"
            else:
                raise GolemError(
                    "frida_root_unavailable",
                    "frida-server requires a rooted emulator/device, but neither adb shell nor su is root",
                    hints=[
                        "Use Golem's AVD backend with a google_apis image.",
                        "For a non-root production device, embed an authorized Frida Gadget build instead.",
                    ],
                    context={"serial": self._serial},
                )
        await run(
            ["adb", "-s", self._serial, "shell", launch],
            check=False,
            timeout=10,
        )
        for _ in range(20):
            await asyncio.sleep(0.5)
            verify = await run(
                ["adb", "-s", self._serial, "shell", "pidof", FRIDA_SERVER_NAME],
                check=False,
                timeout=10,
            )
            if verify.stdout.strip():
                log.info("frida-server started on %s", self._serial)
                return
        raise GolemError(
            "frida_server_start_failed",
            "frida-server did not become ready within 10 seconds",
            hints=["Check SELinux/root policy and inspect adb logcat for a crash."],
            context={"serial": self._serial, "path": FRIDA_SERVER_PATH},
        )

    async def _auto_download_server(self) -> None:
        """Download frida-server matching the installed frida Python version."""
        import frida
        version = frida.__version__

        arch_result = await run(
            ["adb", "-s", self._serial, "shell", "getprop", "ro.product.cpu.abi"],
            timeout=10,
        )
        abi = arch_result.stdout.strip()
        arch_map = {"x86_64": "x86_64", "x86": "x86", "arm64-v8a": "arm64", "armeabi-v7a": "arm"}
        arch = arch_map.get(abi)
        if arch is None:
            raise GolemError(
                "frida_abi_unsupported",
                f"cannot map Android ABI {abi!r} to a Frida server build",
                context={"serial": self._serial, "abi": abi},
            )

        filename = f"frida-server-{version}-android-{arch}"
        url = f"https://github.com/frida/frida/releases/download/{version}/{filename}.xz"

        cache_dir = config.GOLEM_HOME / "cache" / "frida"
        cache_dir.mkdir(parents=True, exist_ok=True)
        cached = cache_dir / filename

        if not cached.exists():
            log.info("downloading frida-server %s for %s...", version, arch)
            compressed = cached.with_suffix(cached.suffix + ".xz")
            try:
                await asyncio.get_running_loop().run_in_executor(
                    None, _download_and_decompress, url, compressed, cached
                )
            except (OSError, urllib.error.URLError, lzma.LZMAError) as exc:
                compressed.unlink(missing_ok=True)
                cached.unlink(missing_ok=True)
                raise GolemError(
                    "frida_download_failed",
                    f"could not download/decompress Frida server {version} for {arch}",
                    hints=["Verify network access to github.com/frida/frida releases and retry."],
                    context={"url": url, "exception": str(exc)},
                ) from exc

        log.info("pushing frida-server to device...")
        await run(
            ["adb", "-s", self._serial, "push", str(cached), FRIDA_SERVER_PATH],
            timeout=120,
            error_code="frida_push_failed",
            hints=["Check that the device is online and /data/local/tmp is writable."],
        )
        await run(
            ["adb", "-s", self._serial, "shell", "chmod", "755", FRIDA_SERVER_PATH],
            timeout=30,
            error_code="frida_chmod_failed",
        )
        log.info("frida-server %s (%s) installed on device", version, arch)

    async def attach(
        self,
        target: str | int,
        *,
        timeout: float = 15,
        package_hint: str | None = None,
    ) -> None:
        """Attach to a process, waiting for late process creation when named."""
        if not self._device:
            await self.connect()
        deadline = asyncio.get_running_loop().time() + timeout
        last_error: Exception | None = None
        while True:
            try:
                self._session = await asyncio.get_running_loop().run_in_executor(
                    None, self._device.attach, target
                )
                self._session.on("detached", self._handle_detached)
                self._detached_reason = None
                self._target_package = package_hint or (
                    target if isinstance(target, str) else None
                )
                self._target_pid = target if isinstance(target, int) else None
                self._correlation_id = new_correlation_id()
                log.info("frida attached to %s", target)
                return
            except Exception as exc:  # noqa: BLE001 - Frida exposes version-specific subclasses
                last_error = exc
            if isinstance(target, int) or asyncio.get_running_loop().time() >= deadline:
                break
            await asyncio.sleep(0.5)
        raise GolemError(
            "frida_attach_failed",
            f"could not attach Frida to {target} within {timeout:g}s",
            hints=[
                "Launch the package first, or use spawn mode for early instrumentation.",
                "Check for a separate :service process with golem_frida_processes.",
                "Run golem_doctor with the dynamic profile.",
            ],
            context={"target": target, "exception": str(last_error)},
        )

    async def spawn(self, package: str, *, paused: bool = True) -> int:
        """Spawn an app and optionally pause it for early instrumentation."""
        if not self._device:
            await self.connect()
        pid = self._device.spawn([package])
        self._session = self._device.attach(pid)
        self._session.on("detached", self._handle_detached)
        self._detached_reason = None
        self._target_package = package
        self._target_pid = pid
        self._correlation_id = new_correlation_id()
        log.info("spawned %s (pid=%d, paused=%s)", package, pid, paused)
        if not paused:
            self._device.resume(pid)
        return pid

    def resume(self, pid: int) -> None:
        """Resume a spawned process."""
        if self._device:
            self._device.resume(pid)
            log.info("resumed pid %d", pid)

    async def load_script(self, name: str, source: str | None = None) -> ScriptHandle:
        """Load a Frida script by name (from scripts/ dir) or raw source."""
        if not self._session:
            raise RuntimeError("not attached to any process")

        if source is None:
            script_path = config.FRIDA_SCRIPTS_DIR / f"{name}.js"
            if not script_path.exists():
                raise FileNotFoundError(f"script not found: {script_path}")
            source = script_path.read_text()

        source = await self._bridge_aware_source(name, source)

        script = self._session.create_script(source)
        handle = ScriptHandle(name=name, script=script)
        self._scripts[name] = handle

        def on_msg(message, data):
            self._handle_message(name, message, data)

        script.on("message", on_msg)
        await asyncio.get_running_loop().run_in_executor(None, script.load)
        await asyncio.sleep(0.1)
        if handle.errors:
            details = handle.errors[-1]
            await self.unload_script(name)
            raise GolemError(
                "frida_script_failed",
                f"Frida rejected script {name!r}: {details.get('description', 'unknown script error')}",
                hints=["Inspect the script stack and verify its hooks against this Android/app version."],
                context={"script": name, "error": details},
            )
        log.info("loaded frida script '%s'", name)
        return handle

    async def _bridge_aware_source(self, name: str, source: str) -> str:
        """Bundle the Java bridge for Frida 17+ API-loaded Java agents."""
        import frida
        try:
            major = int(frida.__version__.split(".", 1)[0])
        except ValueError:
            major = 0
        if major < 17 or not __import__("re").search(r"\bJava\s*\.", source):
            return source

        project = config.GOLEM_HOME / "cache" / "frida-agent"
        bridge = project / "node_modules" / "frida-java-bridge" / "package.json"
        project.mkdir(parents=True, exist_ok=True)
        async with _BRIDGE_BUILD_LOCK:
            if not bridge.is_file():
                log.info("installing Frida 17 Java bridge into %s...", project)
                await run(
                    ["frida-pm", "install", "frida-java-bridge"],
                    cwd=project,
                    timeout=180,
                    error_code="frida_bridge_install_failed",
                    hints=["Verify access to registry.npmjs.org and retry."],
                )

            bridge_version = json.loads(bridge.read_text()).get("version", "unknown")
            digest = hashlib.sha256(
                f"{frida.__version__}:{bridge_version}:{source}".encode()
            ).hexdigest()[:16]
            entry = project / f"{name}-{digest}.js"
            bundle_path = project / f"{name}-{digest}.bundle.js"
            if bundle_path.is_file():
                return bundle_path.read_text()

            entry.write_text(
                'import Java from "frida-java-bridge";\n'
                "globalThis.Java = Java;\n"
                + source
            )

            def compile_agent() -> str:
                compiler = frida.Compiler()
                diagnostics: list[str] = []
                compiler.on("diagnostics", lambda item: diagnostics.append(str(item)))
                try:
                    return compiler.build(str(entry), project_root=str(project))
                except Exception as exc:
                    suffix = (
                        f"; diagnostics: {'; '.join(diagnostics[-10:])}"
                        if diagnostics else ""
                    )
                    raise GolemError(
                        "frida_compile_failed",
                        f"could not bundle the Java bridge for {name}: {exc}{suffix}",
                        context={"script": name, "project": str(project)},
                    ) from exc

            bundle = await asyncio.get_running_loop().run_in_executor(None, compile_agent)
            temporary = bundle_path.with_suffix(bundle_path.suffix + ".tmp")
            temporary.write_text(bundle)
            temporary.replace(bundle_path)
            entry.unlink(missing_ok=True)
            log.info(
                "compiled Frida 17 Java agent '%s' with bridge %s",
                name,
                bridge_version,
            )
            return bundle

    async def load_scripts(self, *names: str) -> list[ScriptHandle]:
        """Load multiple scripts by name."""
        if len(names) < 2:
            return [await self.load_script(name) for name in names]
        if len(set(names)) != len(names):
            raise GolemError("frida_script_duplicate", "script names must be unique")
        if not self._session:
            raise RuntimeError("not attached to any process")

        sections = []
        for name in names:
            script_path = config.FRIDA_SCRIPTS_DIR / f"{name}.js"
            if not script_path.is_file():
                raise FileNotFoundError(f"script not found: {script_path}")
            tag = json.dumps(name)
            sections.append(
                "(function (send) {\n"
                + script_path.read_text()
                + "\n})(function (payload, data) {\n"
                + "  if (payload && typeof payload === 'object') "
                + f"payload.__golem_script = {tag};\n"
                + "  globalThis.send(payload, data);\n"
                + "});\n"
            )
        bundle_name = "bundle-" + "-".join(names)
        source = await self._bridge_aware_source(bundle_name, "\n".join(sections))
        script = self._session.create_script(source)
        handles = [ScriptHandle(name=name, script=script) for name in names]
        for handle in handles:
            self._scripts[handle.name] = handle

        def on_msg(message, data):
            route = names[0]
            if message.get("type") == "send":
                payload = message.get("payload")
                if isinstance(payload, dict):
                    tagged = payload.pop("__golem_script", None)
                    if tagged in names:
                        route = tagged
            self._handle_message(route, message, data)

        script.on("message", on_msg)
        await asyncio.get_running_loop().run_in_executor(None, script.load)
        await asyncio.sleep(0.1)
        failures = [handle for handle in handles if handle.errors]
        if failures:
            details = failures[-1].errors[-1]
            await self.unload_script(names[0])
            raise GolemError(
                "frida_script_failed",
                f"Frida rejected script bundle: {details.get('description', 'unknown script error')}",
                context={"scripts": list(names), "error": details},
            )
        log.info("loaded frida scripts %s as one agent", ", ".join(names))
        return handles

    async def unload_script(self, name: str) -> None:
        """Unload a script by name."""
        handle = self._scripts.get(name)
        if handle and handle.script:
            related = [
                key for key, item in self._scripts.items()
                if item.script is handle.script
            ]
            try:
                handle.script.unload()
            except Exception as exc:  # noqa: BLE001 - unloading a detached script is harmless
                log.debug("could not unload Frida script %s: %s", name, exc)
            for key in related:
                item = self._scripts.pop(key, None)
                if item:
                    item.active = False
            log.info("unloaded frida script%s '%s'", "s" if len(related) > 1 else "", ", ".join(related))

    async def run_snippet(self, js: str) -> Any:
        """Run a one-off JS snippet in the current session."""
        if not self._session:
            raise RuntimeError("not attached to any process")
        script = self._session.create_script(js)
        result = []

        def on_msg(message, data):
            if message.get("type") == "send":
                result.append(message.get("payload"))

        script.on("message", on_msg)
        await asyncio.get_running_loop().run_in_executor(None, script.load)
        await asyncio.sleep(0.5)
        script.unload()
        return result[0] if result else None

    def get_messages(self, script_name: str | None = None) -> list[dict]:
        """Get collected messages, optionally filtered by script."""
        if script_name:
            handle = self._scripts.get(script_name)
            return list(handle.messages) if handle else []
        return list(self._message_log)

    def clear_messages(self, script_name: str | None = None) -> None:
        """Clear collected messages."""
        if script_name:
            handle = self._scripts.get(script_name)
            if handle:
                handle.messages.clear()
        else:
            self._message_log.clear()
            for h in self._scripts.values():
                h.messages.clear()

    async def list_processes(self) -> list[dict]:
        """List running processes on the device."""
        if not self._device:
            await self.connect()
        procs = await asyncio.get_running_loop().run_in_executor(
            None, self._device.enumerate_processes
        )
        return [{"pid": p.pid, "name": p.name} for p in procs]

    async def detach(self) -> None:
        """Detach from current session."""
        for name in list(self._scripts.keys()):
            await self.unload_script(name)
        if self._session:
            try:
                self._session.detach()
            except Exception as exc:  # noqa: BLE001 - detach must be idempotent
                log.debug("Frida session was already detached: %s", exc)
            self._session = None
            log.info("frida detached")

    def _handle_message(self, script_name: str, message: dict, data: Any) -> None:
        msg_type = message.get("type")
        if msg_type == "send":
            payload = message.get("payload", {})
            event = runtime_event(
                source=f"frida:{script_name}",
                payload=payload,
                session=self._session_name,
                device=self._serial,
                package=self._target_package,
                pid=self._target_pid,
                correlation_id=self._correlation_id,
            )
            entry = {
                "script": script_name,
                "payload": payload,
                "event": event.to_dict(),
            }
            handle = self._scripts.get(script_name)
            self._append_entry(entry, handle)
            self._on_message(script_name, payload)
        elif msg_type == "error":
            handle = self._scripts.get(script_name)
            if handle:
                handle.errors.append(message)
                handle.degraded = True
            payload = {
                "type": "instrumentation_error",
                "description": message.get("description", ""),
                "stack": message.get("stack"),
                "file_name": message.get("fileName"),
                "line_number": message.get("lineNumber"),
            }
            entry = {
                "script": script_name,
                "payload": payload,
                "event": runtime_event(
                    source=f"frida:{script_name}",
                    payload=payload,
                    session=self._session_name,
                    device=self._serial,
                    package=self._target_package,
                    pid=self._target_pid,
                    correlation_id=self._correlation_id,
                ).to_dict(),
            }
            self._append_entry(entry, handle)
            log.error("frida error in '%s': %s", script_name, message.get("description", ""))

    def _handle_detached(self, reason, crash=None) -> None:
        self._detached_reason = str(reason)
        self._session = None
        for handle in self._scripts.values():
            handle.active = False
        crash_text = str(crash) if crash else None
        entry = {
            "script": "frida",
            "payload": {
                "type": "detached",
                "reason": str(reason),
                "crash": _truncate(crash_text, 8192) if crash_text else None,
                "crash_truncated": bool(crash_text and len(crash_text) > 8192),
                "crash_sha256": hashlib.sha256(crash_text.encode()).hexdigest()
                if crash_text else None,
            },
        }
        entry["event"] = runtime_event(
            source="frida",
            payload=entry["payload"],
            session=self._session_name,
            device=self._serial,
            package=self._target_package,
            pid=self._target_pid,
            correlation_id=self._correlation_id,
        ).to_dict()
        self._append_entry(entry)
        log.warning("frida session detached: %s", reason)

    def _append_entry(self, entry: dict, handle: ScriptHandle | None = None) -> None:
        if len(self._message_log) == self._message_log.maxlen:
            self._dropped_messages += 1
        self._message_log.append(entry)
        if handle is not None:
            if len(handle.messages) == handle.messages.maxlen:
                handle.dropped_messages += 1
            handle.messages.append(entry)

    def _default_on_message(self, script_name: str, payload: Any) -> None:
        msg_type = payload.get("type", "?") if isinstance(payload, dict) else "?"
        log.debug("[frida:%s] %s: %s", script_name, msg_type, _truncate(str(payload), 200))

    @property
    def is_attached(self) -> bool:
        return self._session is not None

    @property
    def loaded_scripts(self) -> list[str]:
        return [n for n, h in self._scripts.items() if h.active]

    @property
    def detached_reason(self) -> str | None:
        return self._detached_reason

    @property
    def message_stats(self) -> dict:
        return {
            "retained": len(self._message_log),
            "dropped": self._dropped_messages,
            "capacity": self._message_log.maxlen,
            "scripts": {
                name: {
                    "retained": len(handle.messages),
                    "dropped": handle.dropped_messages,
                    "capacity": handle.messages.maxlen,
                    "degraded": handle.degraded,
                }
                for name, handle in self._scripts.items()
            },
        }

    @staticmethod
    def available_scripts() -> list[str]:
        """List available scripts in the scripts/ directory."""
        if not config.FRIDA_SCRIPTS_DIR.exists():
            return []
        return sorted(
            p.stem for p in config.FRIDA_SCRIPTS_DIR.glob("*.js")
        )


def _truncate(s: str, n: int) -> str:
    return s[:n] + "..." if len(s) > n else s


def _download_and_decompress(url: str, compressed: Path, output: Path) -> None:
    """Download an XZ asset atomically using only the Python standard library."""
    request = urllib.request.Request(url, headers={"User-Agent": "golem-android/0.7"})
    temporary = output.with_suffix(output.suffix + ".tmp")
    try:
        with urllib.request.urlopen(request, timeout=120) as response, compressed.open("wb") as handle:
            while chunk := response.read(1024 * 1024):
                handle.write(chunk)
        with lzma.open(compressed, "rb") as source, temporary.open("wb") as destination:
            while chunk := source.read(1024 * 1024):
                destination.write(chunk)
        temporary.chmod(0o755)
        temporary.replace(output)
    finally:
        temporary.unlink(missing_ok=True)
        compressed.unlink(missing_ok=True)
