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


def ensure_dirs():
    for d in (GOLEM_HOME, PROFILES_DIR, ARTIFACTS_DIR):
        d.mkdir(parents=True, exist_ok=True)
