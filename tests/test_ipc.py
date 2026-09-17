import base64
import json

import pytest

from golem.errors import GolemError
from golem.ipc import (
    IPCProbeRequest,
    PROBE_PACKAGE,
    _MANIFEST,
    _parse_instrumentation_result,
    _parse_manifest_metadata,
    _resolve_target_route,
    _sanitize_result,
    _transport_outcome,
)


def provider_request(**changes):
    values = {
        "operation": "provider_query",
        "target_package": "com.example.target",
        "uri": "content://com.example.target.items/users/7?token=private",
    }
    values.update(changes)
    return IPCProbeRequest(**values)


def test_request_from_dict_is_strict_and_versioned():
    request = IPCProbeRequest.from_dict(provider_request().to_dict())
    assert request.schema_version == 1

    with pytest.raises(GolemError, match="unknown fields"):
        IPCProbeRequest.from_dict({**request.to_dict(), "surprise": True})
    with pytest.raises(GolemError, match="schema version"):
        IPCProbeRequest.from_dict({**request.to_dict(), "schema_version": 2})


@pytest.mark.parametrize(
    "changes, message",
    [
        ({"target_package": PROBE_PACKAGE}, "fixture packages"),
        ({"uri": "content://user@com.example.target.items/users"}, "unambiguous"),
        ({"uri": "content://com.example.target.items:81/users"}, "unambiguous"),
        ({"uri": "content://com.example.target.items/users#fragment"}, "unambiguous"),
        ({"flags": 1}, "does not accept Intent flags"),
        ({"component": "com.example.target/.Activity"}, "cannot include Intent fields"),
        ({"extras": {"nested": {"no": "objects"}}}, "extras support only"),
        ({"user_id": -1}, "user_id"),
    ],
)
def test_request_rejects_unsafe_or_ambiguous_inputs(changes, message):
    with pytest.raises(GolemError, match=message):
        provider_request(**changes).validate()


def test_request_rejects_component_target_and_operation_mismatch():
    with pytest.raises(GolemError, match="belong to target_package"):
        IPCProbeRequest(
            operation="activity",
            target_package="com.example.target",
            component="com.other/.Activity",
        ).validate()
    with pytest.raises(GolemError, match="provider query fields"):
        IPCProbeRequest(
            operation="service",
            target_package="com.example.target",
            component="com.example.target/.Service",
            projection=["id"],
        ).validate()


def test_request_redacts_values_and_uri_path():
    request = provider_request(selection="id=?", selection_args=["secret-id"])
    request.validate()
    safe = request.sanitized_dict()
    rendered = json.dumps(safe)
    assert "secret-id" not in rendered
    assert "users/7" not in rendered
    assert "token=private" not in rendered
    assert safe["uri"].startswith("content://com.example.target.items/<path-sha256:")


def test_instrumentation_result_is_bounded_and_correlated():
    request_id = "ipc_" + "a" * 32
    encoded = base64.b64encode(
        json.dumps({"request_id": request_id, "ok": True}).encode()
    ).decode()
    parsed = _parse_instrumentation_result(
        f"INSTRUMENTATION_RESULT: result={encoded}\nINSTRUMENTATION_CODE: -1\n",
        request_id,
    )
    assert parsed["ok"] is True

    with pytest.raises(GolemError, match="exactly one"):
        _parse_instrumentation_result("INSTRUMENTATION_CODE: 0\n", request_id)
    with pytest.raises(GolemError, match="submitted request"):
        _parse_instrumentation_result(
            f"INSTRUMENTATION_RESULT: result={encoded}\n", "ipc_other"
        )


def test_result_semantics_do_not_claim_a_vulnerability():
    assert _transport_outcome({"ok": True}, "activity") == "framework_accepted"
    assert _transport_outcome({"ok": True}, "provider_query") == "target_call_completed"
    assert (
        _transport_outcome(
            {"ok": False, "error_class": "java.lang.SecurityException"}, "activity"
        )
        == "permission_denied"
    )
    safe = _sanitize_result({"ok": False, "error": "private target value"})
    assert "error" not in safe
    assert safe["error_metadata"]["sha256"]


def test_installed_manifest_metadata_proves_exact_route_ownership_and_type():
    xml = """<manifest xmlns:android="http://schemas.android.com/apk/res/android"
        package="com.example.target" android:versionCode="7" android:versionName="1.2">
      <application android:permission="com.example.DEFAULT">
        <activity android:name=".OpenActivity" android:exported="true" />
        <service android:name=".OpenService" android:exported="false" />
        <provider android:name=".Items" android:authorities="com.example.items;com.example.alt"
            android:exported="true" android:readPermission="com.example.READ" />
      </application>
    </manifest>"""
    parsed = _parse_manifest_metadata(xml, "com.example.target")
    snapshot = {"components": parsed["components"]}
    activity = _resolve_target_route(
        snapshot,
        IPCProbeRequest(
            operation="activity",
            target_package="com.example.target",
            component="com.example.target/.OpenActivity",
        ),
    )
    assert activity["type"] == "activity"
    provider = _resolve_target_route(
        snapshot,
        provider_request(uri="content://com.example.items/"),
    )
    assert provider["read_permission"] == "com.example.READ"

    with pytest.raises(GolemError, match="operation type"):
        _resolve_target_route(
            snapshot,
            IPCProbeRequest(
                operation="activity",
                target_package="com.example.target",
                component="com.example.target/.OpenService",
            ),
        )


def test_fixture_controller_is_not_exported_and_uses_instrumentation():
    assert '<activity android:name=".ProbeActivity" android:exported="false"' in _MANIFEST
    assert '<instrumentation android:name=".ProbeRunner"' in _MANIFEST
