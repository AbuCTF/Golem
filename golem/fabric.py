"""ARM device fabric — native arm64 Android on an arm64 host via a redroid container.

The highest-leverage dynamic-analysis backend: an arm64-only app (Flutter/Unity/native) run under
x86 emulation + ARM translation is structurally Frida-blind (the translated arm64 libraries never
appear in ``Process.enumerateModules()``). The fix is to run the app on a real arm64 kernel. A
redroid container on an arm64 host does exactly that — the app executes natively on the host kernel,
no emulator, no KVM, no translation, so Frida hooks its native ``.so`` by export like a physical
device. It boots in seconds (a container, not a VM) and needs only the ``binder_linux`` module.

``RedroidDevice`` is a :class:`~golem.device.Device` backend: it manages the container lifecycle on a
local or SSH-reachable arm64 host and exposes an ADB serial (the host's reachable IP + mapped port)
that the rest of Golem — Session, Frida fleet, uiautomator2 — drives unchanged.

Host requirements: aarch64 Linux, Docker, and a kernel with ``binder_linux`` (Oracle Ampere, AWS
Graviton, Hetzner/Scaleway arm, and most arm64 cloud images ship it). Proven on Oracle Ampere A1.
"""

from __future__ import annotations

import logging
import shlex

from golem.device import Device, DeviceInfo
from golem.errors import GolemError
from golem.runner import run

log = logging.getLogger(__name__)

# Lighter than 14; boots fast and runs Flutter (Impeller/Vulkan) under SwiftShader guest GPU.
DEFAULT_IMAGE = "redroid/redroid:13.0.0-latest"
GPU_MODE = "guest"  # software rendering — the only option on a headless, GPU-less cloud host.


class RedroidDevice(Device):
    """Native arm64 Android via a redroid container on a (local or remote) arm64 host."""

    def __init__(
        self,
        name: str = "golem-redroid",
        host: str | None = None,
        image: str = DEFAULT_IMAGE,
        adb_port: int = 5555,
        data_dir: str | None = None,
    ):
        self.name = name
        self.host = host  # None = local; else an SSH host alias (e.g. "sage").
        self.image = image
        self.adb_port = adb_port
        self.data_dir = data_dir or f"~/.golem/redroid-{name}"
        self._ip: str | None = None

    # ---- host command plumbing (local or over SSH) -----------------------------------------

    async def _sh(self, cmd: str, *, check: bool = True, timeout: int = 60):
        """Run a shell command on the fabric host (local or via SSH)."""
        if self.host:
            argv = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", self.host, "bash", "-lc", cmd]
        else:
            argv = ["bash", "-lc", cmd]
        return await run(argv, check=check, timeout=timeout)

    async def _docker(self, args: str, *, check: bool = True, timeout: int = 60):
        return await self._sh(f"sudo docker {args}", check=check, timeout=timeout)

    async def _exec(self, android_cmd: str, *, check: bool = False, timeout: int = 30):
        """Run a command inside the container's Android (no adb needed on the host)."""
        return await self._docker(f"exec {shlex.quote(self.name)} sh -c {shlex.quote(android_cmd)}",
                                  check=check, timeout=timeout)

    async def _host_ip(self) -> str:
        """The host IP the ADB serial connects to — the tailscale IP when present, else localhost."""
        if self._ip:
            return self._ip
        if not self.host:
            self._ip = "localhost"
            return self._ip
        # Prefer the tailnet IP (stable, private) for the adb endpoint.
        r = await self._sh("tailscale ip -4 2>/dev/null | head -1", check=False)
        ip = (r.stdout or "").strip().splitlines()[0] if r.stdout.strip() else ""
        self._ip = ip or self.host
        return self._ip

    # ---- Device interface ------------------------------------------------------------------

    def serial(self) -> str:
        if not self._ip:
            raise RuntimeError(f"redroid {self.name} not booted yet (serial unknown)")
        return f"{self._ip}:{self.adb_port}"

    async def is_running(self) -> bool:
        r = await self._docker(f"ps --filter name=^{self.name}$ --format '{{{{.Status}}}}'", check=False)
        return "Up" in (r.stdout or "")

    async def boot(self) -> str:
        """Ensure binder, launch the container, wait for Android, connect ADB; return the serial."""
        # 1. kernel prerequisite: binder + binderfs.
        await self._sh("sudo modprobe binder_linux 2>/dev/null; "
                       "sudo mkdir -p /dev/binderfs; "
                       "sudo mount -t binder binder /dev/binderfs 2>/dev/null || true", check=False)
        probe = await self._sh("grep -q binder /proc/filesystems && echo ok", check=False)
        if "ok" not in (probe.stdout or ""):
            raise GolemError("fabric_no_binder",
                             "binder_linux unavailable on the fabric host — redroid needs it "
                             "(install a kernel with CONFIG_ANDROID_BINDER_IPC)")
        # 2. launch the container (idempotent: replace any prior instance of this name).
        await self._docker(f"rm -f {shlex.quote(self.name)}", check=False)
        await self._sh(f"mkdir -p {shlex.quote(self.data_dir)}", check=False)
        await self._docker(
            f"run -itd --rm --name {shlex.quote(self.name)} --privileged "
            f"-v {shlex.quote(self.data_dir)}:/data -p 0.0.0.0:{self.adb_port}:5555 "
            f"{shlex.quote(self.image)} "
            f"androidboot.redroid_gpu_mode={GPU_MODE} androidboot.redroid_fps=30",
            timeout=240,  # first run pulls the image.
        )
        # 3. wait for Android init inside the container (adb isn't needed/present on the host).
        import asyncio
        for _ in range(60):
            r = await self._exec("getprop sys.boot_completed")
            if (r.stdout or "").strip() == "1":
                break
            await asyncio.sleep(3)
        else:
            raise TimeoutError(f"redroid {self.name} did not finish Android boot")
        # 4. make it reachable as an adb serial from wherever Golem runs.
        await self._host_ip()
        serial = self.serial()
        await run(["adb", "connect", serial], check=False, timeout=config_adb_timeout())
        log.info("redroid %s up on host=%s, serial=%s (arm64 native)", self.name, self.host or "local", serial)
        return serial

    async def shutdown(self) -> None:
        await run(["adb", "disconnect", self.serial()], check=False) if self._ip else None
        await self._docker(f"rm -f {shlex.quote(self.name)}", check=False)
        log.info("redroid %s shut down", self.name)

    async def info(self) -> DeviceInfo:
        state = "device" if await self.is_running() else "offline"
        abi = (await self._exec("getprop ro.product.cpu.abi")).stdout.strip() or "arm64-v8a"
        api = (await self._exec("getprop ro.build.version.sdk")).stdout.strip()
        return DeviceInfo(
            serial=self.serial() if self._ip else "",
            name=self.name, backend="redroid", arch=abi, rooted=True, state=state,
            api_level=int(api) if api.isdigit() else None,
            model=(await self._exec("getprop ro.product.model")).stdout.strip() or "redroid",
        )

    # ---- fabric conveniences ---------------------------------------------------------------

    async def install_apk(self, local_path: str) -> None:
        """Install an APK into the container. Stages via scp to the host when remote."""
        host_path = f"/tmp/{self.name}-stage.apk"
        if self.host:
            await run(["scp", "-o", "BatchMode=yes", local_path, f"{self.host}:{host_path}"],
                      check=True, timeout=180)
        else:
            host_path = local_path
        await self._docker(f"cp {shlex.quote(host_path)} {shlex.quote(self.name)}:/data/local/tmp/app.apk")
        r = await self._exec("pm install -r -g /data/local/tmp/app.apk", timeout=120)
        if "Success" not in (r.stdout or ""):
            raise GolemError("fabric_install", f"apk install failed: {(r.stdout or '').strip()[-200:]}")

    async def setup_frida(self, local_frida_server: str) -> None:
        """Stage and start frida-server (arm64) inside the container, as root."""
        host_path = f"/tmp/{self.name}-frida-server"
        if self.host:
            await run(["scp", "-o", "BatchMode=yes", local_frida_server, f"{self.host}:{host_path}"],
                      check=True, timeout=120)
        else:
            host_path = local_frida_server
        await self._docker(f"cp {shlex.quote(host_path)} {shlex.quote(self.name)}:/data/local/tmp/frida-server")
        await self._exec("chmod 755 /data/local/tmp/frida-server")
        await self._docker(f"exec -d {shlex.quote(self.name)} /data/local/tmp/frida-server", check=False)
        log.info("frida-server started in redroid %s", self.name)


def config_adb_timeout() -> int:
    from golem import config
    return getattr(config, "ADB_CONNECT_TIMEOUT", 30)
