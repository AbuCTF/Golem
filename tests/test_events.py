from __future__ import annotations

from golem.events import runtime_event
from golem.frida_bridge import FridaBridge, ScriptHandle


def test_runtime_event_preserves_attribution_and_declares_redaction():
    event = runtime_event(
        source="frida:webview_dump",
        payload={
            "type": "sqlite",
            "op": "rawQuery",
            "sql_preview": "SELECT '<redacted>'",
            "tid": "42",
        },
        session="target",
        device="emulator-5554",
        package="com.example.target",
        pid=123,
        correlation_id="trace_1",
    )

    assert event.id.startswith("evt_")
    assert event.channel == "sqlite"
    assert event.kind == "rawQuery"
    assert event.pid == 123
    assert event.tid == 42
    assert event.redaction == "collector_redacted"
    assert event.correlation_id == "trace_1"


def test_frida_messages_keep_legacy_payload_and_add_event_envelope():
    bridge = FridaBridge("emulator-5554", session_name="target")
    bridge._target_package = "com.example.target"
    bridge._target_pid = 123
    bridge._correlation_id = "trace_1"
    bridge._scripts["webview_dump"] = ScriptHandle(
        name="webview_dump", script=None
    )

    bridge._handle_message(
        "webview_dump",
        {"type": "send", "payload": {"type": "webview", "op": "loadUrl"}},
        None,
    )

    message = bridge.get_messages()[0]
    assert message["payload"] == {"type": "webview", "op": "loadUrl"}
    assert message["event"]["source"] == "frida:webview_dump"
    assert message["event"]["package"] == "com.example.target"
    assert message["event"]["pid"] == 123
