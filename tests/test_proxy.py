from __future__ import annotations

import asyncio
import socket

import pytest

from golem.proxy import ProxyServer, _install_apex_cert


def test_proxy_starts_and_stops_on_its_thread_event_loop():
    pytest.importorskip("mitmproxy")
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]

    async def run():
        proxy = ProxyServer(port=port)
        await proxy.start(ignore_hosts=[])
        assert proxy.is_running is True
        await proxy.stop()
        assert proxy.is_running is False

    asyncio.run(run())


def test_apex_install_does_not_treat_not_found_as_service_ready(monkeypatch):
    rounds = 0

    async def no_sleep(delay):
        return None

    async def adb(*args):
        nonlocal rounds
        if args[-2:] == ("getprop", "sys.boot_completed"):
            rounds += 1
            return "1\n", "", 0
        if len(args) >= 4 and args[-3:-1] == ("service", "check"):
            service = args[-1]
            status = "not found" if rounds == 1 else "found"
            return f"Service {service}: {status}\n", "", 0
        if args[-2:] == ("-Zd", "/apex/com.android.conscrypt/cacerts"):
            return (
                "u:object_r:system_security_cacerts_file:s0 "
                "/apex/com.android.conscrypt/cacerts\n",
                "",
                0,
            )
        if args[-1].endswith("/c8750f0d.0"):
            return "c8750f0d.0\n", "", 0
        return "", "", 0

    monkeypatch.setattr(asyncio, "sleep", no_sleep)
    result = asyncio.run(
        _install_apex_cert(
            "emulator-5554",
            "c8750f0d.0",
            "/apex/com.android.conscrypt/cacerts",
            "/data/local/tmp/golem_cacerts",
            adb,
        )
    )

    assert result == "apex"
    assert rounds == 4
