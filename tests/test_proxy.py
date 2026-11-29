from __future__ import annotations

import asyncio
import socket
import base64
import gzip
import json

import pytest

from golem.proxy import (
    CapturedFlow,
    CapturedWebSocketMessage,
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
        content_type="text/plain",
    )

    assert "request_body_base64" not in flow.to_dict()
    exported = flow.to_dict(include_bodies=True)
    assert base64.b64decode(exported["request_body_base64"]) == b"request"
    assert base64.b64decode(exported["response_body_base64"]) == b"response"


def test_captured_flow_redacts_credentials_from_evidence():
    flow = CapturedFlow(
        id="1",
        method="POST",
        url="https://example.test/signup?code=123&mode=test",
        host="example.test",
        path="/signup?code=123&mode=test",
        status_code=403,
        request_headers={
            "Authorization": "Bearer secret",
            "X-Venice-Client-Attestation": "signed secret",
            "Content-Type": "application/x-www-form-urlencoded",
        },
        request_body=b"email=user%40example.test&password=hunter2",
        response_headers={
            "Content-Type": "application/json",
            "Content-Encoding": "gzip",
            "Set-Cookie": "session=secret",
        },
        response_body=gzip.compress(json.dumps({
            "message": "denied",
            "session_id": "secret",
            "nested": {"access_token": "secret"},
        }).encode()),
        timestamp=1.0,
        duration=0.2,
        content_type="application/json",
    )

    exported = flow.to_dict(include_bodies=True)
    request = base64.b64decode(exported["request_body_base64"]).decode()
    response = json.loads(base64.b64decode(exported["response_body_base64"]))

    assert exported["request_headers"]["Authorization"] == "[REDACTED]"
    assert exported["request_headers"]["X-Venice-Client-Attestation"] == "[REDACTED]"
    assert exported["response_headers"]["Set-Cookie"] == "[REDACTED]"
    assert "code=%5BREDACTED%5D" in exported["url"]
    assert "mode=test" in exported["url"]
    assert "password=%5BREDACTED%5D" in request
    assert "user%40example.test" in request
    assert response == {
        "message": "denied",
        "session_id": "[REDACTED]",
        "nested": {"access_token": "[REDACTED]"},
    }


def test_websocket_export_redacts_structured_secrets():
    message = CapturedWebSocketMessage(
        flow_id="1",
        url="wss://example.test/socket?access_token=secret",
        from_client=True,
        content=b'{"type":"auth","token":"secret","value":"kept"}',
        timestamp=1.0,
    )

    exported = message.to_dict(include_content=True)
    content = json.loads(base64.b64decode(exported["content_base64"]))

    assert "access_token=%5BREDACTED%5D" in exported["url"]
    assert content == {"type": "auth", "token": "[REDACTED]", "value": "kept"}


def test_multipart_and_event_stream_exports_redact_structured_secrets():
    boundary = "fixture-boundary"
    request = (
        f"--{boundary}\r\n"
        'content-disposition: form-data; name="password"\r\n\r\n'
        "secret\r\n"
        f"--{boundary}\r\n"
        'content-disposition: form-data; name="note"\r\n\r\n'
        "kept\r\n"
        f"--{boundary}--\r\n"
    ).encode()
    response = (
        b'event: ready\n'
        b'data: {"token":"secret","message":"kept"}\n\n'
        b'data: [DONE]\n\n'
    )
    flow = CapturedFlow(
        id="1",
        method="POST",
        url="https://example.test/stream",
        host="example.test",
        path="/stream",
        status_code=200,
        request_headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
        request_body=request,
        response_headers={"Content-Type": "text/event-stream"},
        response_body=response,
        timestamp=1.0,
        duration=0.2,
        content_type="text/event-stream",
    )

    exported = flow.to_dict(include_bodies=True)
    redacted_request = base64.b64decode(exported["request_body_base64"])
    redacted_response = base64.b64decode(exported["response_body_base64"])

    assert b"secret" not in redacted_request
    assert b"[REDACTED]" in redacted_request
    assert b"kept" in redacted_request
    assert b'"token":"[REDACTED]"' in redacted_response
    assert b'"message":"kept"' in redacted_response
    assert b"data: [DONE]" in redacted_response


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
