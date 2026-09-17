from __future__ import annotations

import asyncio
import sys

from golem import context


def test_health_monitor_parses_display_without_shell_pipe(monkeypatch):
    async def fake_run(command, **kwargs):
        tail = tuple(command[4:] if command[3] == "shell" else command[3:])
        output = {
            ("get-state",): "device\n",
            ("dumpsys", "battery"): "  level: 87\n",
            ("cat", "/proc/meminfo"): "MemAvailable:      409600 kB\n",
            ("df", "/data"): (
                "Filesystem 1K-blocks Used Available Use% Mounted on\n"
                "/dev 100 20 80 20% /data\n"
            ),
            ("cat", "/proc/uptime"): "123.5 9.0\n",
            ("dumpsys", "display"): "mScreenState=ON\n",
        }
        return type("Result", (), {"stdout": output.get(tail, ""), "stderr": ""})()

    class FakeU2:
        def __init__(self):
            self.info = {"ok": True}

    def connect(_serial):
        return FakeU2()

    monkeypatch.setattr(context, "run", fake_run)
    monkeypatch.setitem(
        sys.modules,
        "uiautomator2",
        type("U2", (), {"connect": connect})(),
    )

    status = asyncio.run(context.HealthMonitor("emulator-5554").check())

    assert status.device_online is True
    assert status.battery_level == 87
    assert status.memory_free_mb == 400
    assert status.screen_on is True
    assert status.uptime_seconds == 123.5
