from __future__ import annotations

import asyncio
import socket
import base64

import pytest

from golem.proxy import (
    CapturedFlow,
    GolemAddon,
    ProxyServer,
    _install_apex_cert,
    install_ca_cert,
)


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


def test_captured_flow_only_exports_bodies_when_requested():
    flow = CapturedFlow(
        id="1",
        method="POST",
        url="https://example.test/api",
        host="example.test",
        path="/api",
        status_code=200,
        request_headers={},
        request_body=b"request",
        response_headers={},
        response_body=b"response",
        timestamp=1.0,
        duration=0.2,
        content_type="application/json",
    )

    assert "request_body_base64" not in flow.to_dict()
    exported = flow.to_dict(include_bodies=True)
    assert base64.b64decode(exported["request_body_base64"]) == b"request"
    assert base64.b64decode(exported["response_body_base64"]) == b"response"


def test_addon_bounds_raw_bodies_with_current_mitmproxy_api():
    class Message:
        def __init__(self, content):
            self.raw_content = content
            self.headers = {"content-type": "application/octet-stream"}

    request = Message(b"r" * 1_000_001)
    request.method = "POST"
    request.pretty_url = "https://example.test/api"
    request.pretty_host = "example.test"
    request.path = "/api"
    request.timestamp_start = 1.0
    response = Message(b"s" * 5_000_001)
    response.status_code = 200
    response.timestamp_end = 2.0
    flow = type("Flow", (), {
        "id": "1",
        "request": request,
        "response": response,
    })()

    addon = GolemAddon()
    addon.response(flow)

    assert len(addon.flows[0].request_body) == 1_000_000
    assert len(addon.flows[0].response_body) == 5_000_000


def test_addon_keeps_requests_that_never_receive_a_response():
    request = type("Request", (), {
        "raw_content": b"stream request",
        "headers": {},
        "method": "POST",
        "pretty_url": "https://example.test/stream",
        "pretty_host": "example.test",
        "path": "/stream",
        "timestamp_start": 1.0,
    })()
    flow = type("Flow", (), {"id": "stream", "request": request})()

    addon = GolemAddon()
    addon.request(flow)

    assert len(addon.flows) == 1
    assert addon.flows[0].status_code is None
    assert addon.flows[0].request_body == b"stream request"


def test_addon_captures_bounded_websocket_messages():
    request = type("Request", (), {
        "raw_content": None,
        "headers": {},
        "method": "GET",
        "pretty_url": "wss://example.test/socket",
        "pretty_host": "example.test",
        "path": "/socket",
        "timestamp_start": 1.0,
    })()
    message = type("Message", (), {
        "content": b"w" * 5_000_001,
        "from_client": True,
        "timestamp": 2.0,
    })()
    websocket = type("WebSocket", (), {"messages": [message]})()
    flow = type("Flow", (), {
        "id": "socket",
        "request": request,
        "websocket": websocket,
    })()

    addon = GolemAddon()
    addon.websocket_message(flow)

    assert len(addon.websocket_messages) == 1
    assert len(addon.websocket_messages[0].content) == 5_000_000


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


def test_install_ca_returns_when_apex_cert_is_already_active(monkeypatch, tmp_path):
    cert = tmp_path / "ca.pem"
    cert.write_text("certificate")
    calls = []

    class Process:
        returncode = 0

        def __init__(self, args):
            self.args = args

        async def communicate(self):
            if self.args[0] == "openssl":
                return b"c8750f0d\n", b""
            command = self.args[3:]
            calls.append(command)
            if command == ("root",):
                return b"adbd is already running as root\n", b""
            if command == ("shell", "echo", "ok"):
                return b"ok\n", b""
            if command == ("shell", "getprop", "ro.build.version.sdk"):
                return b"34\n", b""
            if command == ("shell", "ls", "/apex/com.android.conscrypt/cacerts"):
                return b"c8750f0d.0\n", b""
            if command == (
                "shell", "ls", "/apex/com.android.conscrypt/cacerts/c8750f0d.0",
            ):
                return b"/apex/com.android.conscrypt/cacerts/c8750f0d.0\n", b""
            if command == (
                "shell", "ls", "-Zd", "/apex/com.android.conscrypt/cacerts",
            ):
                return b"u:object_r:system_security_cacerts_file:s0 cacerts\n", b""
            return b"", b""

        def kill(self):
            pass

        async def wait(self):
            return 0

    async def create_process(*args, **kwargs):
        return Process(args)

    async def no_sleep(delay):
        return None

    monkeypatch.setattr(asyncio, "create_subprocess_exec", create_process)
    monkeypatch.setattr(asyncio, "sleep", no_sleep)

    assert asyncio.run(install_ca_cert("emulator-5554", cert)) == "apex"
    assert not any("setprop" in command for command in calls)
