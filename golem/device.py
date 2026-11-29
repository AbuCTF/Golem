"""Device abstraction — AVD, Waydroid, or physical device behind a common interface.

Each backend manages lifecycle (boot, shutdown, snapshot) and exposes an ADB serial
that Session uses for all interaction (uiautomator2, Frida, etc).
"""

from __future__ import annotations

import asyncio
import logging
import os
import re
import subprocess
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path

from golem import config
from golem.errors import GolemError
from golem.runner import run

log = logging.getLogger(__name__)


@dataclass
class DeviceInfo:
    serial: str
    name: str
    backend: str
    api_level: int | None = None
    model: str | None = None
    arch: str | None = None
    rooted: bool = False
    state: str = "offline"


class Device(ABC):
    """Common interface for all Android device backends."""

    @abstractmethod
    async def boot(self) -> str:
        """Boot the device, return ADB serial."""

    @abstractmethod
    async def shutdown(self) -> None:
        """Shut down the device."""

    @abstractmethod
    async def is_running(self) -> bool:
        """Check if the device is currently running."""

    @abstractmethod
    def serial(self) -> str:
        """ADB serial for this device."""

    @abstractmethod
    async def info(self) -> DeviceInfo:
        """Get device information."""

    async def wait_boot(self, timeout: int = config.EMULATOR_BOOT_TIMEOUT) -> None:
        """Wait until device finishes booting (sys.boot_completed=1)."""
        serial = self.serial()
        deadline = asyncio.get_running_loop().time() + timeout
        while asyncio.get_running_loop().time() < deadline:
            try:
                result = await run(
                    ["adb", "-s", serial, "shell", "getprop", "sys.boot_completed"],
                    check=False,
                    timeout=10,
                )
                if result.stdout.strip() == "1":
                    log.info("device %s boot complete", serial)
                    return
            except GolemError as exc:
                log.debug("device %s not ready yet: %s", serial, exc.code)
            await asyncio.sleep(2)
        raise TimeoutError(f"device {serial} did not boot within {timeout}s")


class AVDDevice(Device):
    """Android Virtual Device (emulator) backend.

    Creates and manages AVD instances via sdkmanager/avdmanager/emulator.
    This is Golem's primary backend — proven Frida compat, all API levels, snapshots.
    """

    def __init__(
        self,
        name: str,
        *,
        api_level: int = config.DEFAULT_API_LEVEL,
        device_profile: str = config.DEFAULT_DEVICE,
        headless: bool = True,
        gpu: str = "auto",
        ram_mb: int = 4096,
        extra_args: list[str] | None = None,
    ):
        self.name = name
        self.api_level = api_level
        self.device_profile = device_profile
        self.headless = headless
        self.gpu = gpu
        self.ram_mb = ram_mb
        self.extra_args = extra_args or []
        self._process: asyncio.subprocess.Process | None = None
        self._serial: str | None = None
        self._avd_name = f"golem_{name}"

    def serial(self) -> str:
        if not self._serial:
            raise RuntimeError(f"AVD {self.name} not booted yet")
        return self._serial

    async def boot(self) -> str:
        if await self.is_running():
            log.info("AVD %s already running on %s", self._avd_name, self._serial)
            return self._serial

        await self._ensure_avd_exists()

        gpu = self.gpu
        if gpu == "auto" and self.headless:
            gpu = "swiftshader_indirect"

        has_snapshot = self._snapshot_exists("golem_ready")

        try:
            try:
                extra = ["-snapshot", "golem_ready", "-no-snapshot-save"] if has_snapshot else []
                self._serial = await self._boot_with_gpu(gpu, extra_snapshot_args=extra)
            except RuntimeError as e:
                if gpu != "swiftshader_indirect" and "exited with code" in str(e):
                    log.warning("emulator crashed with gpu=%s, retrying with swiftshader_indirect", gpu)
                    self._serial = await self._boot_with_gpu("swiftshader_indirect")
                else:
                    raise

            await self.wait_boot()

            if has_snapshot:
                log.info("AVD %s resumed from golem_ready snapshot", self._avd_name)
            else:
                await self._post_boot_setup()
                await self.snapshot_save("golem_ready")
                log.info("AVD %s golem_ready snapshot saved for next boot", self._avd_name)
        except BaseException:
            await self.shutdown()
            raise

        return self._serial

    def _snapshot_exists(self, snap_name: str) -> bool:
        """Check if a named snapshot exists in the AVD directory."""
        snap_dir = config.default_avd_home() / f"{self._avd_name}.avd" / "snapshots" / snap_name
        return snap_dir.is_dir()

    async def _boot_with_gpu(self, gpu: str, *, extra_snapshot_args: list[str] | None = None) -> str:
        known_before = await self._list_emulator_serials()
        cmd = [
            str(config.EMULATOR_BIN),
            "-avd", self._avd_name,
            "-gpu", gpu,
            "-memory", str(self.ram_mb),
            "-cores", "4",
            "-no-boot-anim",
        ]
        if extra_snapshot_args:
            cmd.extend(extra_snapshot_args)
        else:
            cmd.append("-no-snapshot-save")
        if self.headless:
            cmd.extend(["-no-window", "-no-audio"])
        cmd.extend(["-writable-system"])
        cmd.extend(self.extra_args)

        log.info("booting AVD %s: %s", self._avd_name, " ".join(cmd))
        log_dir = config.GOLEM_HOME / "logs"
        log_dir.mkdir(parents=True, exist_ok=True)
        emulator_log = log_dir / f"{self._avd_name}.log"
        with emulator_log.open("ab", buffering=0) as log_handle:
            process_options = {
                "stdout": log_handle,
                "stderr": asyncio.subprocess.STDOUT,
                "env": self._sdk_env(),
            }
            if os.name == "nt":
                process_options["creationflags"] = (
                    subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.DETACHED_PROCESS
                )
            else:
                process_options["start_new_session"] = True
            self._process = await asyncio.create_subprocess_exec(*cmd, **process_options)

        return await self._find_serial(known_before=known_before, log_path=emulator_log)

    async def _post_boot_setup(self) -> None:
        """One-time fixes after boot: disable captive portal false alarm."""
        for cmd in [
            "settings put global captive_portal_detection_enabled 0",
            "settings put global captive_portal_mode 0",
        ]:
            await run(
                ["adb", "-s", self._serial, "shell", cmd],
                check=False,
                timeout=15,
            )

    async def shutdown(self) -> None:
        if not self._serial:
            self._serial = await self._find_existing_serial()
        if self._serial:
            try:
                await run(
                    ["adb", "-s", self._serial, "emu", "kill"],
                    check=False,
                    timeout=5,
                )
                await asyncio.sleep(2)
            except GolemError as exc:
                log.debug("emulator console shutdown failed: %s", exc.code)
        if self._process:
            try:
                self._process.terminate()
                await asyncio.wait_for(self._process.wait(), timeout=10)
            except (ProcessLookupError, asyncio.TimeoutError):
                if self._process.returncode is None:
                    self._process.kill()
                    await self._process.wait()
            self._process = None
        self._serial = None
        log.info("AVD %s shut down", self._avd_name)

    async def is_running(self) -> bool:
        if not self._serial:
            self._serial = await self._find_existing_serial()
            if not self._serial:
                return False
        proc = await asyncio.create_subprocess_exec(
            "adb", "-s", self._serial, "get-state",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
        out, _ = await proc.communicate()
        return out.strip() == b"device"

    async def info(self) -> DeviceInfo:
        running = await self.is_running()
        model = None
        if running:
            proc = await asyncio.create_subprocess_exec(
                "adb", "-s", self._serial, "shell", "getprop", "ro.product.model",
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
            )
            out, _ = await proc.communicate()
            model = out.decode().strip() or None
        return DeviceInfo(
            serial=self._serial or "not-booted",
            name=self.name,
            backend="avd",
            api_level=self.api_level,
            model=model,
            arch="x86_64",
            rooted=True,
            state="online" if running else "offline",
        )

    async def snapshot_save(self, snap_name: str = "default") -> None:
        _validate_snapshot_name(snap_name)
        result = await run([
            "adb", "-s", self.serial(), "emu", "avd", "snapshot", "save", snap_name,
        ], check=False, timeout=120)
        if result.returncode != 0 or "error" in result.stdout.lower():
            raise GolemError(
                "snapshot_save_failed",
                f"the emulator could not save checkpoint {snap_name!r}",
                hints=["Wait for the emulator to become idle and retry."],
                context=result.to_dict(),
            )
        log.info("snapshot '%s' saved for %s", snap_name, self._avd_name)

    async def snapshot_load(self, snap_name: str = "default") -> None:
        _validate_snapshot_name(snap_name)
        if not self._snapshot_exists(snap_name):
            raise GolemError(
                "snapshot_missing",
                f"checkpoint {snap_name!r} does not exist for {self._avd_name}",
            )
        result = await run([
            "adb", "-s", self.serial(), "emu", "avd", "snapshot", "load", snap_name,
        ], check=False, timeout=120)
        if result.returncode != 0 or "error" in result.stdout.lower():
            raise GolemError(
                "snapshot_load_failed",
                f"the emulator could not load checkpoint {snap_name!r}",
                context=result.to_dict(),
            )
        await self.wait_boot()
        log.info("snapshot '%s' loaded for %s", snap_name, self._avd_name)

    async def _ensure_avd_exists(self) -> None:
        proc = await asyncio.create_subprocess_exec(
            str(config.AVDMANAGER_BIN), "list", "avd", "-c",
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
            env=self._sdk_env(),
        )
        out, _ = await proc.communicate()
        existing = out.decode().strip().splitlines()
        if self._avd_name in existing:
            log.info("AVD %s already exists", self._avd_name)
            return

        image = f"system-images;android-{self.api_level};google_apis;x86_64"
        log.info("creating AVD %s (device=%s, image=%s)", self._avd_name, self.device_profile, image)
        proc = await asyncio.create_subprocess_exec(
            str(config.AVDMANAGER_BIN), "create", "avd",
            "--name", self._avd_name,
            "--device", self.device_profile,
            "--package", image,
            "--force",
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=self._sdk_env(),
        )
        # Answer "no" to custom hardware profile question
        out, err = await proc.communicate(input=b"no\n")
        if proc.returncode != 0:
            raise RuntimeError(f"failed to create AVD: {err.decode()}")

        # Patch config: enable hw keyboard, set RAM
        avd_home = self._sdk_env().get("ANDROID_AVD_HOME", "")
        config_ini = Path(avd_home) / f"{self._avd_name}.avd" / "config.ini"
        if config_ini.exists():
            text = config_ini.read_text()
            text = text.replace("hw.keyboard = no", "hw.keyboard = yes")
            if "hw.keyboard" not in text:
                text += "\nhw.keyboard = yes\n"
            if "hw.ramSize" in text:
                import re
                text = re.sub(r"hw\.ramSize\s*=\s*\S+", f"hw.ramSize = {self.ram_mb}M", text)
            config_ini.write_text(text)

        log.info("AVD %s created", self._avd_name)

    async def _find_serial(
        self,
        timeout: int = 90,
        *,
        known_before: set[str] | None = None,
        log_path: Path | None = None,
    ) -> str:
        """Wait for our new emulator to appear in adb devices."""
        deadline = asyncio.get_running_loop().time() + timeout
        if known_before is None:
            known_before = await self._list_emulator_serials()
        while asyncio.get_running_loop().time() < deadline:
            await asyncio.sleep(2)
            if self._process and self._process.returncode is not None:
                detail = ""
                if log_path and log_path.exists():
                    detail = log_path.read_text(errors="replace")[-2000:]
                raise RuntimeError(
                    f"emulator exited with code {self._process.returncode}: {detail}"
                )
            current = await self._list_emulator_serials()
            new = current - known_before
            if new:
                serial = min(new)
                log.info("AVD %s connected as %s", self._avd_name, serial)
                return serial
        raise TimeoutError(f"AVD {self._avd_name} did not appear in adb devices within {timeout}s")

    async def _find_existing_serial(self) -> str | None:
        """Try to find a running emulator matching this AVD name."""
        for serial in await self._list_emulator_serials():
            for prop in ("ro.boot.qemu.avd_name", "ro.kernel.qemu.avd_name"):
                proc = await asyncio.create_subprocess_exec(
                    "adb", "-s", serial, "shell", "getprop", prop,
                    stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
                )
                out, _ = await proc.communicate()
                if out.decode().strip() == self._avd_name:
                    return serial
        return None

    @staticmethod
    async def _list_emulator_serials() -> set[str]:
        proc = await asyncio.create_subprocess_exec(
            "adb", "devices",
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
        )
        out, _ = await proc.communicate()
        serials = set()
        for line in out.decode().splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0].startswith("emulator-") and parts[1] == "device":
                serials.add(parts[0])
        return serials

    def _sdk_env(self) -> dict[str, str]:
        env = os.environ.copy()
        env["ANDROID_HOME"] = str(config.ANDROID_HOME)
        env["ANDROID_SDK_ROOT"] = str(config.ANDROID_HOME)
        env["ANDROID_AVD_HOME"] = str(config.default_avd_home())
        return env


class PhysicalDevice(Device):
    """Physical Android device connected via USB or network ADB."""

    def __init__(self, name: str, serial: str):
        self.name = name
        self._serial_str = serial

    def serial(self) -> str:
        return self._serial_str

    async def boot(self) -> str:
        if ":" in self._serial_str:
            proc = await asyncio.create_subprocess_exec(
                "adb", "connect", self._serial_str,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            )
            out, _ = await proc.communicate()
            if b"connected" not in out.lower() and b"already" not in out.lower():
                raise RuntimeError(f"failed to connect to {self._serial_str}: {out.decode()}")
        return self._serial_str

    async def shutdown(self) -> None:
        if ":" in self._serial_str:
            await run(
                ["adb", "disconnect", self._serial_str],
                check=False,
                timeout=15,
            )

    async def is_running(self) -> bool:
        proc = await asyncio.create_subprocess_exec(
            "adb", "-s", self._serial_str, "get-state",
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
        )
        out, _ = await proc.communicate()
        return out.strip() == b"device"

    async def info(self) -> DeviceInfo:
        running = await self.is_running()
        model = api = arch = None
        rooted = False
        if running:
            for prop, target in [
                ("ro.product.model", "model"),
                ("ro.build.version.sdk", "api"),
                ("ro.product.cpu.abi", "arch"),
            ]:
                proc = await asyncio.create_subprocess_exec(
                    "adb", "-s", self._serial_str, "shell", "getprop", prop,
                    stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
                )
                out, _ = await proc.communicate()
                val = out.decode().strip()
                if target == "model":
                    model = val
                elif target == "api":
                    try:
                        api = int(val)
                    except ValueError:
                        pass
                elif target == "arch":
                    arch = val
            uid = await run(
                ["adb", "-s", self._serial_str, "shell", "id", "-u"],
                check=False,
                timeout=10,
            )
            rooted = uid.stdout.strip() == "0"
        return DeviceInfo(
            serial=self._serial_str,
            name=self.name,
            backend="physical",
            api_level=api,
            model=model,
            arch=arch,
            rooted=rooted,
            state="online" if running else "offline",
        )


def create_device(name: str, spec: str, **kwargs) -> Device:
    """Create a device from a spec string.

    Formats:
        "avd"               → AVD with defaults (Pixel 7, API 34)
        "avd:pixel_8"       → AVD with specific device profile
        "avd:pixel_7:33"    → AVD with device profile and API level
        "physical:SERIAL"   → physical device by ADB serial
        "usb"               → first USB-connected device
        "redroid"           → native arm64 Android via redroid on the local arm64 host
        "redroid:sage"      → redroid on a remote arm64 host (SSH alias "sage")
        "redroid:sage:name" → …with an explicit container name
    """
    parts = spec.split(":")
    backend = parts[0]

    if backend == "avd":
        device_profile = parts[1] if len(parts) > 1 else config.DEFAULT_DEVICE
        api = int(parts[2]) if len(parts) > 2 else config.DEFAULT_API_LEVEL
        return AVDDevice(name, device_profile=device_profile, api_level=api, **kwargs)
    elif backend == "physical":
        if len(parts) < 2:
            raise ValueError("physical device requires serial: 'physical:SERIAL'")
        return PhysicalDevice(name, serial=spec.split(":", 1)[1])
    elif backend == "usb":
        return PhysicalDevice(name, serial=_find_usb_device())
    elif backend == "redroid":
        from golem.fabric import RedroidDevice
        host = parts[1] if len(parts) > 1 and parts[1] else None
        cname = parts[2] if len(parts) > 2 else f"golem-{name}"
        return RedroidDevice(name=cname, host=host, **kwargs)
    else:
        raise ValueError(f"unknown device backend: {backend}")


def _find_usb_device() -> str:
    result = subprocess.run(
        ["adb", "devices"], capture_output=True, text=True, check=False
    )
    for line in result.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1] == "device" and not parts[0].startswith("emulator-"):
            return parts[0]
    raise RuntimeError("no USB device found — connect a device or use 'avd' backend")


def _validate_snapshot_name(name: str) -> None:
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", name):
        raise GolemError(
            "invalid_snapshot_name",
            "checkpoint names may contain only letters, numbers, dot, dash, and underscore",
        )
