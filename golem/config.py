"""Golem configuration — paths, defaults, environment."""

from __future__ import annotations

import os
import platform
from pathlib import Path

GOLEM_HOME = Path(os.environ.get("GOLEM_HOME", Path.home() / ".golem"))
PROFILES_DIR = GOLEM_HOME / "profiles"
ARTIFACTS_DIR = GOLEM_HOME / "artifacts"
SOCK_PATH = GOLEM_HOME / "golem.sock"
PID_FILE = GOLEM_HOME / "golem.pid"
DAEMON_HOST = os.environ.get("GOLEM_DAEMON_HOST", "127.0.0.1")
DAEMON_PORT = int(os.environ.get("GOLEM_DAEMON_PORT", "48761"))


def _default_android_home() -> Path:
    system = platform.system()
    if system == "Darwin":
        return Path.home() / "Library" / "Android" / "sdk"
    if system == "Windows":
        local = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
        return local / "Android" / "Sdk"
    return Path.home() / "Android" / "Sdk"


def default_avd_home() -> Path:
    """Return the host-native Android Virtual Device directory."""
    configured = os.environ.get("ANDROID_AVD_HOME")
    if configured:
        return Path(configured).expanduser()
    if platform.system() == "Windows":
        return Path(os.environ.get("USERPROFILE", Path.home())) / ".android" / "avd"
    return Path(os.environ.get("XDG_CONFIG_HOME", Path.home())) / ".android" / "avd"


ANDROID_HOME = Path(
    os.environ.get("ANDROID_HOME")
    or os.environ.get("ANDROID_SDK_ROOT")
    or _default_android_home()
).expanduser()
_WINDOWS = platform.system() == "Windows"
EMULATOR_BIN = ANDROID_HOME / "emulator" / ("emulator.exe" if _WINDOWS else "emulator")
SDKMANAGER_BIN = ANDROID_HOME / "cmdline-tools" / "latest" / "bin" / ("sdkmanager.bat" if _WINDOWS else "sdkmanager")
AVDMANAGER_BIN = ANDROID_HOME / "cmdline-tools" / "latest" / "bin" / ("avdmanager.bat" if _WINDOWS else "avdmanager")

DEFAULT_API_LEVEL = 34
DEFAULT_IMAGE = f"system-images;android-{DEFAULT_API_LEVEL};google_apis;x86_64"
DEFAULT_DEVICE = "pixel_7"

FRIDA_SCRIPTS_DIR = Path(__file__).parent / "frida_scripts"

MAX_SESSIONS = 4
ADB_CONNECT_TIMEOUT = 30
EMULATOR_BOOT_TIMEOUT = 300

# Static-analysis stage timeouts. Each entry is (floor_seconds, seconds_per_input_mb, ceiling_seconds):
# the effective timeout grows with the total APK-set size and a GOLEM_TIMEOUT_SCALE multiplier (raise it
# on a loaded host), while an absolute GOLEM_TIMEOUT_<STAGE> env var — or a CLI --stage-timeout flag —
# overrides the scaled value outright. The old flat 600s apktool limit was too short for a 150 MB base.
STAGE_TIMEOUT_DEFAULTS: dict[str, tuple[float, float, float]] = {
    "apktool": (900.0, 6.0, 7200.0),
    "jadx": (1800.0, 12.0, 21600.0),
    "apkid": (300.0, 2.0, 3600.0),
    "hermes": (1800.0, 4.0, 10800.0),
    "scan": (600.0, 1.5, 3600.0),
}


def _env_float(name: str) -> float | None:
    raw = os.environ.get(name)
    if not raw:
        return None
    try:
        value = float(raw)
    except ValueError:
        return None
    return value if value > 0 else None


def stage_timeout_scale() -> float:
    return _env_float("GOLEM_TIMEOUT_SCALE") or 1.0


def resolve_stage_timeout(
    stage: str,
    input_mb: float,
    *,
    override: float | None = None,
    scale: float | None = None,
) -> float:
    """Resolve a static stage's timeout: explicit override > env override > size-scaled default."""
    if override and override > 0:
        return float(override)
    env_override = _env_float(f"GOLEM_TIMEOUT_{stage.upper()}")
    if env_override:
        return env_override
    floor, per_mb, ceiling = STAGE_TIMEOUT_DEFAULTS.get(stage, (600.0, 2.0, 3600.0))
    scale = scale if scale and scale > 0 else stage_timeout_scale()
    effective = (floor + per_mb * max(input_mb, 0.0)) * scale
    return float(max(60.0, min(effective, ceiling * max(scale, 1.0))))


def ensure_dirs():
    for d in (GOLEM_HOME, PROFILES_DIR, ARTIFACTS_DIR):
        d.mkdir(parents=True, exist_ok=True)
