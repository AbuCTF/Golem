from __future__ import annotations

import asyncio
from collections import deque

from golem import config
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


def test_multiple_frida_monitors_share_one_java_agent(tmp_path, monkeypatch):
    class FakeScript:
        def __init__(self):
            self.callback = None
            self.loaded = False
            self.unloaded = False

        def on(self, event, callback):
            assert event == "message"
            self.callback = callback

        def load(self):
            self.loaded = True

        def unload(self):
            self.unloaded = True

    class FakeSession:
        def __init__(self):
            self.script = FakeScript()
            self.source = None

        def create_script(self, source):
            self.source = source
            return self.script

    scripts = tmp_path / "scripts"
    scripts.mkdir()
    (scripts / "first.js").write_text("send({type: 'first'});")
    (scripts / "second.js").write_text("send({type: 'second'});")
    monkeypatch.setattr(config, "FRIDA_SCRIPTS_DIR", scripts)

    bridge = FridaBridge("emulator-5554", session_name="target")
    session = FakeSession()
    bridge._session = session

    async def unchanged(name, source):
        return source

    bridge._bridge_aware_source = unchanged
    handles = asyncio.run(bridge.load_scripts("first", "second"))

    assert len(handles) == 2
    assert handles[0].script is handles[1].script
    assert session.script.loaded is True
    assert session.source.count("globalThis.send") == 2

    session.script.callback(
        {
            "type": "send",
            "payload": {"type": "ready", "__golem_script": "second"},
        },
        None,
    )
    assert bridge.get_messages("second")[0]["payload"] == {"type": "ready"}

    asyncio.run(bridge.unload_script("first"))
    assert session.script.unloaded is True
    assert bridge.loaded_scripts == []


def test_frida_crash_reports_are_bounded_and_fingerprinted():
    bridge = FridaBridge("emulator-5554", session_name="target")
    crash = "frame\n" * 10000

    bridge._handle_detached("process-terminated", crash)

    payload = bridge.get_messages()[0]["payload"]
    assert len(payload["crash"]) <= 8195
    assert payload["crash_truncated"] is True
    assert len(payload["crash_sha256"]) == 64
