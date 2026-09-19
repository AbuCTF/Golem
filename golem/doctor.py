"""Host and device readiness diagnostics for reproducible Android testing."""

from __future__ import annotations

import importlib.util
import os
import platform
import shutil
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

from golem import config
from golem.runner import executable, run


@dataclass(frozen=True)
class Check:
    name: str
    status: str
    detail: str
    required_for: tuple[str, ...] = ()
    hint: str | None = None

    def to_dict(self) -> dict:
        data = asdict(self)
        data["required_for"] = list(self.required_for)
        return data


@dataclass
class DoctorReport:
    platform: dict
    checks: list[Check] = field(default_factory=list)

    @property
    def ready(self) -> bool:
        return not any(check.status == "error" for check in self.checks)

    def to_dict(self) -> dict:
        return {
            "ok": self.ready,
            "platform": self.platform,
            "summary": {
                "ok": sum(c.status == "ok" for c in self.checks),
                "warnings": sum(c.status == "warning" for c in self.checks),
                "errors": sum(c.status == "error" for c in self.checks),
            },
            "checks": [check.to_dict() for check in self.checks],
        }

    def render(self) -> str:
        icon = {"ok": "+", "warning": "!", "error": "-"}
        lines = [
            (
                f"host: {self.platform['system']} {self.platform['machine']} "
                f"(python {self.platform['python']})"
            )
        ]
        for check in self.checks:
            lines.append(f"[{icon[check.status]}] {check.name}: {check.detail}")
            if check.hint and check.status != "ok":
                lines.append(f"    fix: {check.hint}")
        return "\n".join(lines)


_TOOLS = {
    "adb": (("dynamic", "install", "ipc"), "Install Android platform-tools."),
    "java": (("static", "dynamic", "ipc"), "Install a Java 17 or newer runtime."),
    "javac": (("ipc",), "Install a Java development kit."),
    "apkanalyzer": (("ipc",), "Install Android SDK command-line tools."),
    "gplaydl": (("acquire",), "Install the play extra: pip install 'golem[play]'."),
    "apktool": (("static",), "Install apktool or run ./setup.sh."),
    "jadx": (("static",), "Install JADX or run ./setup.sh."),
    "apkid": (("static",), "Install APKiD with the static-analysis extra."),
    "readelf": (
        ("static",),
        "Install LLVM or GNU binutils for native ELF analysis.",
    ),
    "apksigner": (("static", "install", "ipc"), "Install Android SDK build-tools."),
    "frida": (("dynamic",), "Install frida-tools and ensure frida is on PATH."),
    "mitmdump": (("proxy",), "Install the proxy extra: pip install 'golem[proxy]'."),
}


async def diagnose(*, profile: str = "full") -> DoctorReport:
    """Inspect the local host without mutating it.

    ``profile`` may be full, acquire, static, install, dynamic, ipc, or proxy. A
    missing tool is an error only when the selected profile requires it.
    """
    if profile not in {"full", "acquire", "static", "install", "dynamic", "ipc", "proxy"}:
        raise ValueError(f"unknown doctor profile: {profile}")

    report = DoctorReport(
        platform={
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "python": platform.python_version(),
            "android_home": str(config.ANDROID_HOME),
        }
    )

    py_ok = sys.version_info >= (3, 10)
    report.checks.append(
        Check(
            "python",
            "ok" if py_ok else "error",
            platform.python_version(),
            ("all",),
            None if py_ok else "Use Python 3.10 or newer.",
        )
    )

    for name, (features, hint) in _TOOLS.items():
        path = executable(name)
        if name == "readelf":
            path = executable("llvm-readelf") or path or executable("greadelf")
        required = profile == "full" or profile in features
        status = "ok" if path else ("error" if required else "warning")
        report.checks.append(
            Check(
                name,
                status,
                path or "not found",
                features,
                None if path else hint,
            )
        )

    hermes = executable("hbc-decompiler")
    report.checks.append(
        Check(
            "hbc-decompiler",
            "ok" if hermes else "warning",
            hermes or "not installed",
            ("static-hermes",),
            None
            if hermes
            else "Install the Hermes extra for React Native bytecode: pip install 'golem[hermes]'.",
        )
    )

    for name, module, features in [
        ("uiautomator2", "uiautomator2", ("dynamic",)),
        ("frida-python", "frida", ("dynamic",)),
        ("mcp", "mcp", ("agent",)),
    ]:
        found = importlib.util.find_spec(module) is not None
        required = profile == "full" or profile in features
        report.checks.append(
            Check(
                name,
                "ok" if found else ("error" if required else "warning"),
                "installed" if found else "not installed",
                features,
                None if found else f"Install the relevant Golem extra for {name}.",
            )
        )

    sdk_tools = {
        "emulator": config.EMULATOR_BIN,
        "sdkmanager": config.SDKMANAGER_BIN,
        "avdmanager": config.AVDMANAGER_BIN,
    }
    for name, path in sdk_tools.items():
        found = path.is_file() or executable(name) is not None
        required = profile in {"full", "dynamic", "ipc"}
        report.checks.append(
            Check(
                f"android-{name}",
                "ok" if found else ("error" if required else "warning"),
                str(path) if path.is_file() else (executable(name) or "not found"),
                ("dynamic",),
                None
                if found
                else "Set ANDROID_HOME or install Android command-line tools.",
            )
        )

    for name, path, hint in [
        (
            "android-platform-35",
            config.ANDROID_HOME / "platforms" / "android-35" / "android.jar",
            "Install Android SDK platform 35.",
        ),
        (
            "android-build-tools-35.0.0",
            config.ANDROID_HOME / "build-tools" / "35.0.0" / "apksigner",
            "Install Android SDK build-tools 35.0.0.",
        ),
    ]:
        found = path.is_file() or (path.with_suffix(".bat").is_file() if os.name == "nt" else False)
        required = profile in {"full", "ipc"}
        report.checks.append(Check(
            name,
            "ok" if found else ("error" if required else "warning"),
            str(path) if found else "not found",
            ("ipc",),
            None if found else hint,
        ))

    if platform.system() == "Linux":
        kvm = Path("/dev/kvm")
        present = kvm.exists()
        writable = present and os.access(kvm, os.R_OK | os.W_OK)
        report.checks.append(
            Check(
                "kvm",
                "ok" if writable else "warning",
                "available"
                if writable
                else ("present but inaccessible" if present else "not available"),
                ("dynamic",),
                None
                if writable
                else "The emulator still works without KVM, but will be much slower.",
            )
        )
    else:
        report.checks.append(
            Check(
                "host-acceleration",
                "warning",
                f"automatic acceleration checks are not implemented for {platform.system()}",
                ("dynamic",),
                "Verify the Android Emulator hypervisor for this host manually.",
            )
        )

    usage = shutil.disk_usage(config.GOLEM_HOME.parent)
    free_gib = usage.free / (1024**3)
    report.checks.append(
        Check(
            "disk-space",
            "ok" if free_gib >= 10 else "warning",
            f"{free_gib:.1f} GiB free",
            ("all",),
            None
            if free_gib >= 10
            else "Keep at least 10 GiB free for SDK images and decompilation output.",
        )
    )

    if executable("adb"):
        result = await run(["adb", "devices", "-l"], check=False, timeout=10)
        devices = [
            line.strip() for line in result.stdout.splitlines()[1:] if line.strip()
        ]
        report.checks.append(
            Check(
                "adb-devices",
                "ok" if devices else "warning",
                f"{len(devices)} connected" if devices else "none connected",
                ("dynamic",),
                None
                if devices
                else "Create a Golem AVD or connect a physical device before dynamic testing.",
            )
        )

    return report
