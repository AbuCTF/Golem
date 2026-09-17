from __future__ import annotations

from collections import deque

from golem.events import runtime_event
from golem.frida_bridge import FridaBridge, ScriptHandle


def test_runtime_event_preserves_attribution_and_requires_explicit_redaction():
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
        redaction="collector_redacted",
    )

    assert event.id.startswith("evt_")
    assert event.channel == "sqlite"
    assert event.kind == "rawQuery"
    assert event.pid == 123
    assert event.tid == 42
    assert event.redaction == "collector_redacted"
    assert event.correlation_id == "trace_1"


def test_runtime_event_never_infers_redaction_from_preview_keys():
    event = runtime_event(
        source="test",
        payload={"data_preview": "this may still be sensitive"},
    )
    assert event.redaction == "unverified"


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


def test_frida_message_storage_is_bounded_and_reports_drops():
    bridge = FridaBridge("emulator-5554", session_name="target")
    bridge._message_log = deque(maxlen=2)
    handle = ScriptHandle(name="monitor", script=None)
    handle.messages = deque(maxlen=1)
    bridge._scripts["monitor"] = handle

    for index in range(3):
        bridge._handle_message(
            "monitor", {"type": "send", "payload": {"type": "test", "index": index}}, None
        )

    assert [item["payload"]["index"] for item in bridge.get_messages()] == [1, 2]
    assert bridge.message_stats["dropped"] == 1
    assert bridge.message_stats["scripts"]["monitor"]["dropped"] == 2


def test_async_frida_error_becomes_a_visible_degraded_event():
    bridge = FridaBridge("emulator-5554", session_name="target")
    handle = ScriptHandle(name="monitor", script=None)
    bridge._scripts["monitor"] = handle

    bridge._handle_message(
        "monitor",
        {"type": "error", "description": "hook failed", "lineNumber": 7},
        None,
    )

    message = bridge.get_messages()[0]
    assert message["payload"]["type"] == "instrumentation_error"
    assert message["event"]["kind"] == "instrumentation_error"
    assert handle.degraded is True
