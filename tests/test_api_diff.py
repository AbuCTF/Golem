from __future__ import annotations

import asyncio
import hashlib
import json
import threading
import traceback
from dataclasses import FrozenInstanceError
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from golem.api_diff import (
    ApiDifferentialEngine,
    DifferentialPlan,
    ExactSecretRedactor,
    LocalHttpTransport,
    RequestTemplate,
    SecretRef,
    StateActionBoundary,
    TransportResponse,
    run_api_differential,
)
from golem.evidence import EvidenceStore
from golem.errors import GolemError
from golem.policy import PolicyGate


def _plan(**overrides):
    data = {
        "schema_version": 1,
        "id": "ownership-check",
        "request": {
            "id": "record",
            "method": "GET",
            "url": "http://127.0.0.1:8080/records/${value.record_id}",
            "headers": {"Authorization": "Bearer ${secret.access_token}"},
        },
        "principals": {
            "owner": {"secrets": {"access_token": {"provider": "env", "key": "OWNER_TOKEN"}}},
            "other": {"secrets": {"access_token": {"provider": "env", "key": "OTHER_TOKEN"}}},
        },
        "values": {"record_id": "owner-record"},
        "cases": [
            {
                "id": "other-principal",
                "control_principal": "owner",
                "mutation": {"dimension": "principal", "value": "other"},
            }
        ],
    }
    data.update(overrides)
    return data


class FakeTransport:
    def __init__(self, responder):
        self.responder = responder
        self.requests = []

    async def send(self, request):
        self.requests.append(request)
        return self.responder(request)


class FakeProbe:
    def boundary(self, *, case_id, phase):
        return StateActionBoundary("http://127.0.0.1:8080/state", "GET")

    async def capture(self, *, case_id, phase):
        return {"case": case_id, "owner": "owner-record"}


class FakeController:
    def __init__(self):
        self.calls = []
        self.cleanup_calls = []
        self.finalize_calls = []

    def boundary(self, *, case_id, branch, phase):
        return StateActionBoundary("http://127.0.0.1:8080/state/reset", "POST")

    async def prepare(self, *, case_id, branch):
        self.calls.append((case_id, branch))

    async def cleanup(self, *, case_id, branch, outcome):
        self.cleanup_calls.append((case_id, branch, outcome))

    async def finalize(self, *, outcome):
        self.finalize_calls.append(outcome)


def test_types_are_frozen_and_parser_rejects_unknown_fields():
    request = RequestTemplate.from_dict(_plan()["request"])
    with pytest.raises(FrozenInstanceError):
        request.method = "POST"

    bad = _plan(extra=True)
    with pytest.raises(GolemError) as failure:
        DifferentialPlan.from_dict(bad)
    assert failure.value.code == "api_diff_schema_invalid"
    assert failure.value.context["unknown"] == ["extra"]

    mixed = _plan()
    mixed["principals"][1] = mixed["principals"]["owner"]
    with pytest.raises(GolemError) as failure:
        DifferentialPlan.from_dict(mixed)
    assert failure.value.code == "api_diff_schema_invalid"


@pytest.mark.asyncio
async def test_daemon_api_diff_validation_is_parse_only():
    from golem.daemon import Daemon

    payload = await Daemon()._rpc_api_diff({
        "name": "fixture",
        "action": "validate",
        "plan": _plan(),
    })
    assert payload["validated"] is True
    assert payload["executed"] is False


@pytest.mark.parametrize(
    "change",
    [
        {"headers": {"Authorization": "Bearer inline-token"}},
        {"url": "http://user:password@127.0.0.1:8080/records/1"},
        {"method": "POST", "url": "http://127.0.0.1:8080/login", "json": {"password": "inline"}},
        {"method": "POST", "url": "http://127.0.0.1:8080/login", "json": {"accessToken": "inline"}},
        {"method": "POST", "url": "http://127.0.0.1:8080/login", "json": {"refreshToken": "inline"}},
        {"method": "POST", "url": "http://127.0.0.1:8080/login", "json": {"sessionId": "inline"}},
        {"method": "POST", "url": "http://127.0.0.1:8080/login", "json": {"csrfToken": "inline"}},
        {"method": "POST", "url": "http://127.0.0.1:8080/login", "json": {"CSRFToken": "inline"}},
    ],
)
def test_inline_secrets_are_rejected(change):
    request = dict(_plan()["request"])
    request.update(change)
    with pytest.raises(GolemError) as failure:
        RequestTemplate.from_dict(request)
    assert failure.value.code == "api_diff_inline_secret"


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com/records/1",
        "http://localhost/records/1",
        "http://192.168.1.10/records/1",
        "http://10.0.2.2/records/1",
        "http://${value.host}/records/1",
    ],
)
def test_first_slice_only_accepts_literal_local_hosts(url):
    request = dict(_plan()["request"], url=url)
    with pytest.raises(GolemError) as failure:
        RequestTemplate.from_dict(request)
    assert failure.value.code == "api_diff_scope_invalid"


@pytest.mark.parametrize(
    "path",
    [
        "/records/../admin",
        "/records/%2e%2e/admin",
        "/records/%252e%252e/admin",
        "/records/%5cadmin",
    ],
)
def test_ambiguous_and_multiply_encoded_paths_are_rejected(path):
    request = dict(_plan()["request"], url=f"http://127.0.0.1:8080{path}")
    with pytest.raises(GolemError) as failure:
        RequestTemplate.from_dict(request)
    assert failure.value.code == "api_diff_url_invalid"


def test_semicolon_path_parameters_are_rejected_before_policy_matching():
    request = dict(
        _plan()["request"],
        url="http://127.0.0.1:8080/records/allowed;admin=true",
    )
    with pytest.raises(GolemError) as failure:
        RequestTemplate.from_dict(request)
    assert failure.value.code == "api_diff_url_invalid"


def test_environment_is_the_only_secret_provider_and_missing_values_are_structured():
    with pytest.raises(GolemError) as failure:
        SecretRef.from_dict({"provider": "inline", "key": "value"})
    assert failure.value.code == "api_diff_secret_provider_invalid"

    reference = SecretRef.from_dict({"provider": "env", "key": "TOKEN"})
    with pytest.raises(GolemError) as failure:
        reference.resolve({})
    assert failure.value.code == "api_diff_secret_missing"


def test_case_has_exactly_one_mutation_object_and_sensitive_header_mutation_is_rejected():
    bad = _plan()
    bad["cases"] = [
        {
            "id": "bad",
            "control_principal": "owner",
            "mutation": {
                "dimension": "header",
                "location": "Authorization",
                "value": "Bearer replacement",
            },
        }
    ]
    with pytest.raises(GolemError) as failure:
        DifferentialPlan.from_dict(bad)
    assert failure.value.code == "api_diff_inline_secret"

    bad = _plan()
    bad["cases"][0]["mutation"]["query"] = {"id": "other"}
    with pytest.raises(GolemError) as failure:
        DifferentialPlan.from_dict(bad)
    assert failure.value.code == "api_diff_schema_invalid"


def test_case_count_is_bounded():
    bad = _plan()
    bad["cases"] = bad["cases"] * 21
    with pytest.raises(GolemError) as failure:
        DifferentialPlan.from_dict(bad)
    assert failure.value.code == "api_diff_bounds_invalid"


@pytest.mark.asyncio
async def test_control_and_mutant_execute_sequentially_and_result_has_no_verdict():
    def respond(request):
        token = dict(request.headers)["Authorization"]
        owner = "owner" if token.endswith("owner-secret") else "other"
        return TransportResponse(200, (("Content-Type", "application/json"),), f'{{"owner":"{owner}"}}'.encode())

    transport = FakeTransport(respond)
    result = await ApiDifferentialEngine(transport).run(
        DifferentialPlan.from_dict(_plan()),
        environ={"OWNER_TOKEN": "owner-secret", "OTHER_TOKEN": "other-secret"},
    )

    assert [dict(request.headers)["Authorization"] for request in transport.requests] == [
        "Bearer owner-secret",
        "Bearer other-secret",
    ]
    assert all(request.follow_redirects is False for request in transport.requests)
    assert result.sequential is True
    assert result.verdict is None
    assert result.cases[0].classification == "different"
    assert result.cases[0].response_equal is False


@pytest.mark.asyncio
async def test_exact_secrets_are_redacted_from_response_probe_and_transport_error():
    secret = "unique-owner-secret"
    transport = FakeTransport(
        lambda request: TransportResponse(
            200,
            (("X-Echo", secret), ("Set-Cookie", f"session={secret}")),
            f"prefix:{secret}:suffix".encode(),
        )
    )
    result = await ApiDifferentialEngine(
        transport,
        state_probe=FakeProbe(),
        state_controller=FakeController(),
    ).run(
        DifferentialPlan.from_dict(_plan()),
        environ={"OWNER_TOKEN": secret, "OTHER_TOKEN": "other-secret"},
    )
    serialized = repr(result)
    assert secret not in serialized
    assert result.cases[0].control.body_text == "<non-json body omitted>"
    assert all(name != "set-cookie" for name, _ in result.cases[0].control.headers)
    assert result.cases[0].state_equal is True

    class FailingTransport:
        async def send(self, request):
            raise RuntimeError(f"failed with {secret}")

    with pytest.raises(GolemError) as failure:
        await ApiDifferentialEngine(FailingTransport()).run(
            DifferentialPlan.from_dict(_plan()),
            environ={"OWNER_TOKEN": secret, "OTHER_TOKEN": "other-secret"},
        )
    assert secret not in str(failure.value)
    assert "details were suppressed" in str(failure.value)
    rendered_traceback = "".join(
        traceback.format_exception(type(failure.value), failure.value, failure.value.__traceback__)
    )
    assert secret not in rendered_traceback


@pytest.mark.asyncio
async def test_probe_state_rejects_opaque_objects_without_stringifying_them():
    class SecretObject:
        def __str__(self):
            return "PROBE-SERVER-SECRET"

    class OpaqueProbe:
        def boundary(self, *, case_id, phase):
            return StateActionBoundary("http://127.0.0.1:8080/state", "GET")

        async def capture(self, *, case_id, phase):
            return {"opaque": SecretObject()}

    with pytest.raises(GolemError) as failure:
        await ApiDifferentialEngine(
            FakeTransport(lambda request: TransportResponse(204)),
            state_probe=OpaqueProbe(),
            state_controller=FakeController(),
        ).run(
            DifferentialPlan.from_dict(_plan()),
            environ={"OWNER_TOKEN": "owner-secret", "OTHER_TOKEN": "other-secret"},
        )
    assert failure.value.code == "api_diff_probe_error"
    assert "PROBE-SERVER-SECRET" not in str(failure.value)


@pytest.mark.asyncio
async def test_response_comparison_uses_raw_values_before_redaction():
    transport = FakeTransport(
        lambda request: TransportResponse(
            200,
            body=dict(request.headers)["Authorization"].removeprefix("Bearer ").encode(),
        )
    )
    result = await ApiDifferentialEngine(transport).run(
        DifferentialPlan.from_dict(_plan()),
        environ={"OWNER_TOKEN": "same-length-a", "OTHER_TOKEN": "same-length-b"},
    )
    case = result.cases[0]
    assert case.control.body_text == case.mutant.body_text == "<non-json body omitted>"
    assert case.response_equal is False
    assert case.classification == "different"


@pytest.mark.asyncio
async def test_redirect_is_observed_and_never_followed_by_engine():
    transport = FakeTransport(lambda request: TransportResponse(302, (("Location", "https://example.com"),), b""))
    result = await ApiDifferentialEngine(transport).run(
        DifferentialPlan.from_dict(_plan()),
        environ={"OWNER_TOKEN": "owner-secret", "OTHER_TOKEN": "other-secret"},
    )
    assert len(transport.requests) == 2
    assert result.cases[0].classification == "redirect_refused"
    assert result.cases[0].control.redirect_refused is True


@pytest.mark.asyncio
async def test_query_header_path_and_json_mutations_do_not_change_template():
    request = {
        "id": "update",
        "method": "PATCH",
        "url": "http://127.0.0.1:8080/records/one?view=short",
        "headers": {"Authorization": "Bearer ${secret.access_token}", "X-Mode": "safe"},
        "json": {"record": {"name": "before"}},
    }
    base = _plan(request=request)
    base["cases"] = [
        {"id": "query", "control_principal": "owner", "mutation": {"dimension": "query", "location": "view", "value": "full"}},
        {"id": "header", "control_principal": "owner", "mutation": {"dimension": "header", "location": "X-Mode", "value": "other"}},
        {"id": "path", "control_principal": "owner", "mutation": {"dimension": "path", "location": "2", "value": "two"}},
        {"id": "json", "control_principal": "owner", "mutation": {"dimension": "json_pointer", "location": "/record/name", "value": "after"}},
    ]
    plan = DifferentialPlan.from_dict(base)
    transport = FakeTransport(lambda request: TransportResponse(204))
    controller = FakeController()
    await ApiDifferentialEngine(
        transport,
        state_probe=FakeProbe(),
        state_controller=controller,
    ).run(
        plan,
        environ={"OWNER_TOKEN": "owner-secret", "OTHER_TOKEN": "other-secret"},
    )
    assert controller.calls == [
        ("query", "control"), ("query", "mutant"),
        ("header", "control"), ("header", "mutant"),
        ("path", "control"), ("path", "mutant"),
        ("json", "control"), ("json", "mutant"),
    ]
    assert plan.request.url.endswith("/records/one?view=short")
    assert json_body(plan.request) == {"record": {"name": "before"}}
    mutants = transport.requests[1::2]
    assert "view=full" in mutants[0].url
    assert dict(mutants[1].headers)["X-Mode"] == "other"
    assert "/records/two" in mutants[2].url
    assert json_body_bytes(mutants[3].body) == {"record": {"name": "after"}}


def json_body(request):
    return json.loads(request.json_body)


def json_body_bytes(body):
    return json.loads(body)


@pytest.mark.asyncio
async def test_write_requests_fail_closed_without_probe_and_baseline_controller():
    request = dict(
        _plan()["request"],
        method="POST",
        url="http://127.0.0.1:8080/records",
        json={"record": "one"},
    )
    plan = DifferentialPlan.from_dict(_plan(request=request))
    with pytest.raises(GolemError) as failure:
        await ApiDifferentialEngine(FakeTransport(lambda request: TransportResponse(204))).run(
            plan,
            environ={"OWNER_TOKEN": "owner-secret", "OTHER_TOKEN": "other-secret"},
        )
    assert failure.value.code == "api_diff_state_isolation_required"


@pytest.mark.asyncio
async def test_rendering_preserves_json_and_url_structure_and_rejects_header_injection():
    request = {
        "id": "structured",
        "method": "POST",
        "url": "http://127.0.0.1:8080/records/${value.record_id}",
        "headers": {"Authorization": "Bearer ${secret.access_token}"},
        "json": {"note": "${secret.access_token}"},
    }
    plan_data = _plan(request=request, values={"record_id": "one/two?admin=true"})
    plan = DifferentialPlan.from_dict(plan_data)
    transport = FakeTransport(lambda request: TransportResponse(204))
    token = '\"},\"admin\":true,\"x\":\"'
    await ApiDifferentialEngine(
        transport,
        state_probe=FakeProbe(),
        state_controller=FakeController(),
    ).run(plan, environ={"OWNER_TOKEN": token, "OTHER_TOKEN": "other"})
    control = transport.requests[0]
    assert "/records/one%2Ftwo%3Fadmin%3Dtrue" in control.url
    assert json.loads(control.body) == {"note": token}

    with pytest.raises(GolemError) as failure:
        await ApiDifferentialEngine(
            FakeTransport(lambda request: TransportResponse(204)),
            state_probe=FakeProbe(),
            state_controller=FakeController(),
        ).run(
            plan,
            environ={"OWNER_TOKEN": "valid\r\nX-Injected: yes", "OTHER_TOKEN": "other"},
        )
    assert failure.value.code == "api_diff_render_invalid"


def test_header_injection_sensitive_mutations_and_invalid_placeholders_are_rejected():
    request = dict(_plan()["request"])
    request["headers"] = {"Authorization": "Bearer ${secret.access_token}", "X-Test": "ok\r\nInjected: yes"}
    with pytest.raises(GolemError) as failure:
        RequestTemplate.from_dict(request)
    assert failure.value.code == "api_diff_schema_invalid"

    request = dict(_plan()["request"])
    request["headers"] = {"Host": "internal.example"}
    with pytest.raises(GolemError) as failure:
        RequestTemplate.from_dict(request)
    assert failure.value.code == "api_diff_header_forbidden"

    data = _plan()
    data["cases"][0]["mutation"] = {
        "dimension": "header",
        "location": "Host",
        "value": "internal.example",
    }
    with pytest.raises(GolemError) as failure:
        DifferentialPlan.from_dict(data)
    assert failure.value.code == "api_diff_header_forbidden"

    for mutation in (
        {"dimension": "query", "location": "access_token", "value": "literal"},
        {"dimension": "json_pointer", "location": "/password", "value": "literal"},
    ):
        data = _plan()
        data["cases"][0]["mutation"] = mutation
        with pytest.raises(GolemError) as failure:
            DifferentialPlan.from_dict(data)
        assert failure.value.code == "api_diff_inline_secret"

    data = _plan()
    data["request"] = dict(data["request"], url="http://127.0.0.1/${broken}")
    with pytest.raises(GolemError) as failure:
        DifferentialPlan.from_dict(data)
    assert failure.value.code == "api_diff_placeholder_invalid"


@pytest.mark.asyncio
async def test_sensitive_query_secret_reference_renders_without_becoming_inline_plan_data():
    request = dict(
        _plan()["request"],
        url="http://127.0.0.1:8080/records/1?access_token=${secret.access_token}",
        headers={},
    )
    transport = FakeTransport(lambda request: TransportResponse(204))
    await ApiDifferentialEngine(transport).run(
        DifferentialPlan.from_dict(_plan(request=request)),
        environ={"OWNER_TOKEN": "owner secret", "OTHER_TOKEN": "other secret"},
    )
    assert "access_token=owner%20secret" in transport.requests[0].url
    assert "access_token=other%20secret" in transport.requests[1].url


def test_redactor_covers_mapping_keys_and_derived_secret_forms():
    secret = "a private token"
    redactor = ExactSecretRedactor([secret])
    value = {
        secret: [
            "a%20private%20token",
            "YSBwcml2YXRlIHRva2Vu",
        ]
    }
    assert secret not in repr(redactor.value(value))
    assert "a%20private%20token" not in repr(redactor.value(value))
    assert "YSBwcml2YXRlIHRva2Vu" not in repr(redactor.value(value))


@pytest.mark.asyncio
async def test_output_body_is_bounded_and_hashes_redacted_body():
    secret = "unique-private-token"
    body = (secret + ":") * 400
    result = await ApiDifferentialEngine(
        FakeTransport(lambda request: TransportResponse(200, body=body.encode()))
    ).run(
        DifferentialPlan.from_dict(_plan()),
        environ={"OWNER_TOKEN": secret, "OTHER_TOKEN": "other-secret"},
    )
    observation = result.cases[0].control
    assert len(observation.body_text.encode()) <= 2048
    assert observation.body_length == len(body.encode())
    assert observation.body_truncated is True
    assert observation.body_sha256 != hashlib.sha256(body.encode()).hexdigest()
    assert secret not in repr(result)


@pytest.mark.asyncio
async def test_response_credentials_are_structurally_redacted():
    body = json.dumps({
        "user": "fixture-user",
        "refresh_token": "new-server-secret",
        "accessToken": "camel-access-secret",
        "sessionId": "camel-session-secret",
        "nested": {"jwt": "signed-server-secret"},
    }).encode()
    result = await ApiDifferentialEngine(
        FakeTransport(lambda request: TransportResponse(
            200,
            (("Content-Type", "application/json"), ("X-Auth-Token", "header-secret")),
            body,
        ))
    ).run(
        DifferentialPlan.from_dict(_plan()),
        environ={"OWNER_TOKEN": "owner-secret", "OTHER_TOKEN": "other-secret"},
    )
    serialized = repr(result)
    assert "new-server-secret" not in serialized
    assert "signed-server-secret" not in serialized
    assert "camel-access-secret" not in serialized
    assert "camel-session-secret" not in serialized
    assert "header-secret" not in serialized
    assert "fixture-user" in result.cases[0].control.body_text
    assert result.cases[0].control.body_kind == "json_redacted"


@pytest.mark.asyncio
async def test_sensitive_header_values_affect_semantic_comparison_without_being_emitted():
    responses = [
        TransportResponse(200, (("X-Auth-Token", "control-secret"),), b'{"ok":true}'),
        TransportResponse(200, (("X-Auth-Token", "mutant-secret"),), b'{"ok":true}'),
    ]
    result = await ApiDifferentialEngine(
        FakeTransport(lambda request: responses.pop(0))
    ).run(
        DifferentialPlan.from_dict(_plan()),
        environ={"OWNER_TOKEN": "owner-secret", "OTHER_TOKEN": "other-secret"},
    )
    case = result.cases[0]
    assert case.semantic_equal is False
    assert case.classification == "different"
    assert "control-secret" not in repr(case)
    assert "mutant-secret" not in repr(case)


@pytest.mark.asyncio
async def test_structural_response_limits_are_reported_as_truncation():
    body = json.dumps({"items": list(range(1025))}).encode()
    result = await ApiDifferentialEngine(
        FakeTransport(lambda request: TransportResponse(200, body=body))
    ).run(
        DifferentialPlan.from_dict(_plan()),
        environ={"OWNER_TOKEN": "owner-secret", "OTHER_TOKEN": "other-secret"},
    )
    assert result.cases[0].control.body_truncated is True


@pytest.mark.asyncio
async def test_local_transport_does_not_follow_redirects():
    calls = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            calls.append(self.path)
            self.send_response(302)
            self.send_header("Location", "/second")
            self.end_headers()

        def log_message(self, format, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        request = RequestTemplate.from_dict(
            {
                "id": "redirect",
                "method": "GET",
                "url": f"http://127.0.0.1:{server.server_port}/first",
            }
        )
        rendered = ApiDifferentialEngine._render(request, {}, {})
        response = await LocalHttpTransport().send(rendered)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
    assert response.status == 302
    assert calls == ["/first"]


@pytest.mark.asyncio
async def test_high_level_runner_requires_policy_and_secret_name_authorization(tmp_path):
    gate = PolicyGate(tmp_path / "profile")
    evidence = EvidenceStore("api-runner", base_dir=tmp_path / "artifacts")
    with pytest.raises(GolemError) as failure:
        await run_api_differential(
            _plan(),
            session_name="api-runner",
            policy_gate=gate,
            evidence_store=evidence,
            environ={"OWNER_TOKEN": "owner", "OTHER_TOKEN": "other"},
        )
    assert failure.value.code == "api_diff_policy_required"

    policy_path = tmp_path / "scope.json"
    policy_path.write_text(json.dumps({
        "version": 1,
        "name": "local fixture",
        "mode": "enforce",
        "expires_at": 4102444800,
        "hosts": ["127.0.0.1"],
        "uri_schemes": ["http"],
        "allowed_actions": ["api.diff.run"],
        "allowed_classes": ["read"],
        "secret_env_keys": ["OWNER_TOKEN"],
        "http_origins": ["http://127.0.0.1:8080"],
        "http_path_patterns": ["/records/*"],
        "http_methods": ["GET"],
    }))
    gate.apply(policy_path)
    with pytest.raises(GolemError) as failure:
        await run_api_differential(
            _plan(),
            session_name="api-runner",
            policy_gate=gate,
            evidence_store=evidence,
            environ={"OWNER_TOKEN": "owner", "OTHER_TOKEN": "other"},
        )
    assert failure.value.code == "api_diff_secret_not_authorized"
    assert failure.value.context["environment_keys"] == ["OTHER_TOKEN"]


@pytest.mark.asyncio
async def test_high_level_runner_records_redacted_neutral_evidence(tmp_path, monkeypatch):
    gate = PolicyGate(tmp_path / "profile")
    policy_path = tmp_path / "scope.json"
    policy_path.write_text(json.dumps({
        "version": 1,
        "name": "local fixture",
        "mode": "enforce",
        "expires_at": 4102444800,
        "hosts": ["127.0.0.1"],
        "uri_schemes": ["http"],
        "allowed_actions": ["api.diff.run", "api.diff.request"],
        "allowed_classes": ["read"],
        "secret_env_keys": ["OWNER_TOKEN", "OTHER_TOKEN"],
        "http_origins": ["http://127.0.0.1:8080"],
        "http_path_patterns": ["/records/*"],
        "http_methods": ["GET"],
    }))
    gate.apply(policy_path)
    evidence = EvidenceStore("api-evidence", base_dir=tmp_path / "artifacts")

    async def respond(self, request):
        return TransportResponse(
            200,
            body=dict(request.headers)["Authorization"].encode(),
        )

    monkeypatch.setattr(LocalHttpTransport, "send", respond)
    payload = await run_api_differential(
        _plan(),
        session_name="api-evidence",
        policy_gate=gate,
        evidence_store=evidence,
        environ={"OWNER_TOKEN": "owner-secret", "OTHER_TOKEN": "other-secret"},
    )
    saved = evidence.read(payload["evidence_id"])
    assert payload["verdict"] is None
    assert payload["result"]["verdict"] is None
    assert "owner-secret" not in saved
    assert "other-secret" not in saved
    assert len(payload["events"]) == 1
    assert payload["events"][0]["redaction"] == (
        "known_input_secrets_and_named_sensitive_response_fields_removed"
    )
    actions = [json.loads(line).get("action") for line in gate.audit_path.read_text().splitlines()]
    assert actions.count("api.diff.run") == 1
    assert actions.count("api.diff.request") == 2


@pytest.mark.asyncio
async def test_write_preflight_requires_remote_write_class(tmp_path):
    gate = PolicyGate(tmp_path / "profile")
    policy_path = tmp_path / "scope.json"
    policy_path.write_text(json.dumps({
        "version": 1,
        "name": "local fixture",
        "mode": "enforce",
        "expires_at": 4102444800,
        "hosts": ["127.0.0.1"],
        "uri_schemes": ["http"],
        "http_origins": ["http://127.0.0.1:8080"],
        "http_path_patterns": ["/records"],
        "http_methods": ["POST"],
        "allowed_actions": ["api.diff.run"],
        "allowed_classes": ["read", "local_write"],
        "secret_env_keys": ["OWNER_TOKEN", "OTHER_TOKEN"],
    }))
    gate.apply(policy_path)
    request = dict(
        _plan()["request"],
        method="POST",
        url="http://127.0.0.1:8080/records",
        json={"record": "one"},
    )
    with pytest.raises(GolemError) as failure:
        await run_api_differential(
            _plan(request=request),
            session_name="api-write",
            policy_gate=gate,
            evidence_store=EvidenceStore("api-write", base_dir=tmp_path / "artifacts"),
            state_probe=FakeProbe(),
            state_controller=FakeController(),
            environ={"OWNER_TOKEN": "owner-secret", "OTHER_TOKEN": "other-secret"},
        )
    assert failure.value.code == "policy_denied"
    assert failure.value.context["classification"] == "remote_write"


@pytest.mark.asyncio
async def test_write_run_audits_request_probe_prepare_cleanup_and_finalize(tmp_path, monkeypatch):
    gate = PolicyGate(tmp_path / "profile")
    policy_path = tmp_path / "scope.json"
    policy_path.write_text(json.dumps({
        "version": 1,
        "name": "local fixture",
        "mode": "enforce",
        "expires_at": 4102444800,
        "hosts": ["127.0.0.1"],
        "uri_schemes": ["http"],
        "http_origins": ["http://127.0.0.1:8080"],
        "http_path_patterns": ["/records", "/state", "/state/reset"],
        "http_methods": ["GET", "POST"],
        "allowed_actions": [
            "api.diff.run",
            "api.diff.request",
            "api.diff.state.prepare",
            "api.diff.state.probe",
            "api.diff.state.cleanup",
            "api.diff.state.finalize",
        ],
        "allowed_classes": ["read", "remote_write"],
        "secret_env_keys": ["OWNER_TOKEN", "OTHER_TOKEN"],
    }))
    gate.apply(policy_path)

    async def respond(self, request):
        return TransportResponse(204)

    monkeypatch.setattr(LocalHttpTransport, "send", respond)
    request = dict(
        _plan()["request"],
        method="POST",
        url="http://127.0.0.1:8080/records",
        json={"record": "one"},
    )
    controller = FakeController()
    payload = await run_api_differential(
        _plan(request=request),
        session_name="api-write-success",
        policy_gate=gate,
        evidence_store=EvidenceStore("api-write-success", base_dir=tmp_path / "artifacts"),
        state_probe=FakeProbe(),
        state_controller=controller,
        environ={"OWNER_TOKEN": "owner-secret", "OTHER_TOKEN": "other-secret"},
    )
    assert payload["tool_completed"] is True
    actions = [json.loads(line).get("action") for line in gate.audit_path.read_text().splitlines()]
    assert actions.count("api.diff.run") == 1
    assert actions.count("api.diff.request") == 2
    assert actions.count("api.diff.state.prepare") == 2
    assert actions.count("api.diff.state.probe") == 4
    assert actions.count("api.diff.state.cleanup") == 2
    assert actions.count("api.diff.state.finalize") == 1


@pytest.mark.asyncio
async def test_failed_run_persists_sanitized_partial_journal(tmp_path, monkeypatch):
    gate = PolicyGate(tmp_path / "profile")
    policy_path = tmp_path / "scope.json"
    policy_path.write_text(json.dumps({
        "version": 1,
        "name": "local fixture",
        "mode": "enforce",
        "expires_at": 4102444800,
        "hosts": ["127.0.0.1"],
        "uri_schemes": ["http"],
        "http_origins": ["http://127.0.0.1:8080"],
        "http_path_patterns": ["/records/*"],
        "http_methods": ["GET"],
        "allowed_actions": ["api.diff.run", "api.diff.request"],
        "allowed_classes": ["read"],
        "secret_env_keys": ["OWNER_TOKEN", "OTHER_TOKEN"],
    }))
    gate.apply(policy_path)
    evidence = EvidenceStore("api-failure", base_dir=tmp_path / "artifacts")

    async def respond(self, request):
        if dict(request.headers)["Authorization"].endswith("other-secret"):
            raise RuntimeError("transport exposed other-secret")
        return TransportResponse(200, body=b'{"ok":true}')

    monkeypatch.setattr(LocalHttpTransport, "send", respond)

    with pytest.raises(GolemError) as failure:
        await run_api_differential(
            _plan(),
            session_name="api-failure",
            policy_gate=gate,
            evidence_store=evidence,
            environ={"OWNER_TOKEN": "owner-secret", "OTHER_TOKEN": "other-secret"},
        )
    assert failure.value.code == "api_diff_transport_error"
    saved = evidence.read(failure.value.context["evidence_id"])
    assert "other-secret" not in saved
    assert '"stage": "request_completed"' in saved
    assert '"stage": "branch_failed"' in saved


@pytest.mark.asyncio
async def test_semantic_json_comparison_can_ignore_volatile_fields():
    responses = [
        TransportResponse(200, body=b'{"id":1,"nonce":"first"}'),
        TransportResponse(200, body=b'{ "nonce": "second", "id": 1 }'),
    ]
    data = _plan()
    data["request"] = dict(data["request"], ignore_json_pointers=["/nonce"])
    result = await ApiDifferentialEngine(
        FakeTransport(lambda request: responses.pop(0))
    ).run(
        DifferentialPlan.from_dict(data),
        environ={"OWNER_TOKEN": "owner-secret", "OTHER_TOKEN": "other-secret"},
    )
    case = result.cases[0]
    assert case.byte_equal is False
    assert case.semantic_equal is True
    assert case.response_equal is True
    assert case.classification == "equivalent"


@pytest.mark.asyncio
async def test_unequal_write_baseline_stops_mutant_and_still_cleans_up():
    class UnequalProbe:
        def boundary(self, *, case_id, phase):
            return StateActionBoundary("http://127.0.0.1:8080/state", "GET")

        async def capture(self, *, case_id, phase):
            return {"baseline": "second" if phase == "mutant_before" else "first"}

    request = dict(
        _plan()["request"],
        method="POST",
        url="http://127.0.0.1:8080/records",
        json={"record": "one"},
    )
    controller = FakeController()
    transport = FakeTransport(lambda request: TransportResponse(204))
    with pytest.raises(GolemError) as failure:
        await ApiDifferentialEngine(
            transport,
            state_probe=UnequalProbe(),
            state_controller=controller,
        ).run(
            DifferentialPlan.from_dict(_plan(request=request)),
            environ={"OWNER_TOKEN": "owner-secret", "OTHER_TOKEN": "other-secret"},
        )
    assert failure.value.code == "api_diff_isolation_failed"
    assert len(transport.requests) == 1
    assert controller.cleanup_calls == [
        ("other-principal", "control", "completed"),
        ("other-principal", "mutant", "failed"),
    ]
    assert controller.finalize_calls == ["failed"]


@pytest.mark.asyncio
async def test_state_hooks_declare_and_authorize_exact_boundaries():
    class TrackingAuthorizer:
        def __init__(self):
            self.calls = []

        async def authorize(self, **kwargs):
            self.calls.append((
                kwargs["action"],
                kwargs["classification"],
                kwargs["request"].url,
                kwargs["request"].method,
            ))

    authorizer = TrackingAuthorizer()
    await ApiDifferentialEngine(
        FakeTransport(lambda request: TransportResponse(204)),
        state_probe=FakeProbe(),
        state_controller=FakeController(),
        authorizer=authorizer,
    ).run(
        DifferentialPlan.from_dict(_plan()),
        environ={"OWNER_TOKEN": "owner-secret", "OTHER_TOKEN": "other-secret"},
    )
    reset_calls = [call for call in authorizer.calls if call[0].startswith("api.diff.state")]
    assert ("api.diff.state.prepare", "remote_write", "http://127.0.0.1:8080/state/reset", "POST") in reset_calls
    assert ("api.diff.state.cleanup", "remote_write", "http://127.0.0.1:8080/state/reset", "POST") in reset_calls
    assert ("api.diff.state.finalize", "remote_write", "http://127.0.0.1:8080/state/reset", "POST") in reset_calls
    assert ("api.diff.state.probe", "read", "http://127.0.0.1:8080/state", "GET") in reset_calls


@pytest.mark.asyncio
async def test_missing_cleanup_permission_fails_before_prepare_or_request():
    class DenyCleanup:
        async def authorize(self, **kwargs):
            if kwargs["action"] == "api.diff.state.cleanup":
                raise GolemError("policy_denied", "cleanup is outside policy")

    transport = FakeTransport(lambda request: TransportResponse(204))
    controller = FakeController()
    with pytest.raises(GolemError) as failure:
        await ApiDifferentialEngine(
            transport,
            state_probe=FakeProbe(),
            state_controller=controller,
            authorizer=DenyCleanup(),
        ).run(
            DifferentialPlan.from_dict(_plan()),
            environ={"OWNER_TOKEN": "owner-secret", "OTHER_TOKEN": "other-secret"},
        )
    assert failure.value.code == "policy_denied"
    assert transport.requests == []
    assert controller.calls == []
    assert controller.cleanup_calls == []
    assert controller.finalize_calls == ["failed"]


@pytest.mark.asyncio
async def test_reserved_cleanup_and_finalize_run_after_authorization_expires():
    class ExpiringAuthorizer:
        def __init__(self):
            self.expired = False
            self.actions = []

        async def authorize(self, **kwargs):
            self.actions.append(kwargs["action"])
            if self.expired:
                raise GolemError("policy_denied", "policy expired")

    authorizer = ExpiringAuthorizer()

    def respond(request):
        authorizer.expired = True
        return TransportResponse(204)

    transport = FakeTransport(respond)
    controller = FakeController()
    with pytest.raises(GolemError) as failure:
        await ApiDifferentialEngine(
            transport,
            state_probe=FakeProbe(),
            state_controller=controller,
            authorizer=authorizer,
        ).run(
            DifferentialPlan.from_dict(_plan()),
            environ={"OWNER_TOKEN": "owner-secret", "OTHER_TOKEN": "other-secret"},
        )
    assert failure.value.code == "policy_denied"
    assert len(transport.requests) == 1
    assert controller.cleanup_calls == [("other-principal", "control", "failed")]
    assert controller.finalize_calls == ["failed"]
    assert authorizer.actions.count("api.diff.state.cleanup") == 1
    assert authorizer.actions.count("api.diff.state.finalize") == 1


@pytest.mark.asyncio
async def test_cleanup_and_finalize_survive_repeated_task_cancellation():
    class HangingTransport:
        def __init__(self):
            self.started = asyncio.Event()

        async def send(self, request):
            self.started.set()
            await asyncio.Event().wait()

    class ShieldedController(FakeController):
        def __init__(self):
            super().__init__()
            self.cleanup_started = asyncio.Event()
            self.release_cleanup = asyncio.Event()
            self.cleanup_finished = False

        async def cleanup(self, *, case_id, branch, outcome):
            self.cleanup_started.set()
            await self.release_cleanup.wait()
            self.cleanup_finished = True
            await super().cleanup(case_id=case_id, branch=branch, outcome=outcome)

    transport = HangingTransport()
    controller = ShieldedController()
    task = asyncio.create_task(ApiDifferentialEngine(
        transport,
        state_probe=FakeProbe(),
        state_controller=controller,
    ).run(
        DifferentialPlan.from_dict(_plan()),
        environ={"OWNER_TOKEN": "owner-secret", "OTHER_TOKEN": "other-secret"},
    ))
    await asyncio.wait_for(transport.started.wait(), timeout=1)
    task.cancel()
    await asyncio.wait_for(controller.cleanup_started.wait(), timeout=1)
    task.cancel()
    controller.release_cleanup.set()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert controller.cleanup_finished is True
    assert controller.finalize_calls == ["failed"]


@pytest.mark.asyncio
async def test_primary_and_cleanup_failures_are_reported_together_without_details():
    class FailingController(FakeController):
        async def cleanup(self, *, case_id, branch, outcome):
            raise RuntimeError("cleanup generated secret")

    with pytest.raises(GolemError) as failure:
        await ApiDifferentialEngine(
            FakeTransport(lambda request: (_ for _ in ()).throw(RuntimeError("request secret"))),
            state_probe=FakeProbe(),
            state_controller=FailingController(),
        ).run(
            DifferentialPlan.from_dict(_plan()),
            environ={"OWNER_TOKEN": "owner-secret", "OTHER_TOKEN": "other-secret"},
        )
    assert failure.value.code == "api_diff_lifecycle_failure"
    assert failure.value.context["primary"]["code"] == "api_diff_transport_error"
    assert failure.value.context["lifecycle"]["code"] == "api_diff_state_cleanup_error"
    assert "generated secret" not in str(failure.value)


@pytest.mark.asyncio
async def test_custom_transport_is_bounded_by_engine_timeout():
    class HangingTransport:
        async def send(self, request):
            import asyncio

            await asyncio.Event().wait()

    data = _plan()
    data["request"] = dict(data["request"], timeout_seconds=0.01)
    with pytest.raises(GolemError) as failure:
        await ApiDifferentialEngine(HangingTransport()).run(
            DifferentialPlan.from_dict(data),
            environ={"OWNER_TOKEN": "owner-secret", "OTHER_TOKEN": "other-secret"},
        )
    assert failure.value.code == "api_diff_transport_timeout"


@pytest.mark.asyncio
async def test_synchronous_custom_transport_is_rejected_before_invocation():
    class SyncTransport:
        def __init__(self):
            self.called = False

        def send(self, request):
            self.called = True
            return TransportResponse(200)

    transport = SyncTransport()
    with pytest.raises(GolemError) as failure:
        await ApiDifferentialEngine(transport).run(
            DifferentialPlan.from_dict(_plan()),
            environ={"OWNER_TOKEN": "owner-secret", "OTHER_TOKEN": "other-secret"},
        )
    assert failure.value.code == "api_diff_transport_invalid"
    assert transport.called is False
