from __future__ import annotations

import asyncio
import json

import pytest

pytest.importorskip("mcp")

from mcp.types import CallToolRequest, ListToolsRequest

from golem.mcp_server import create_mcp_server


def test_mcp_advertises_complete_agent_workflow():
    async def list_tools():
        server = create_mcp_server()
        result = await server.request_handlers[ListToolsRequest](ListToolsRequest())
        return result.root.tools

    tools = asyncio.run(list_tools())
    by_name = {tool.name: tool for tool in tools}

    assert len(tools) == len(by_name) == 53

    expected = {
        "golem_doctor",
        "golem_play_pull",
        "golem_static_analyze",
        "golem_target_prepare",
        "golem_install",
        "golem_app_info",
        "golem_fixture",
        "golem_deeplink",
        "golem_logcat",
        "golem_checkpoint",
        "golem_frida_load",
        "golem_frida_processes",
        "golem_experiment",
        "golem_research_graph",
        "golem_exploit_atlas",
        "golem_static_coverage",
        "golem_account_lab",
        "golem_ui_map",
        "golem_scope_policy",
        "golem_ipc_probe",
        "golem_api_diff",
        "golem_benchmark",
    }
    assert expected <= by_name.keys()
    assert (
        by_name["golem_static_analyze"].inputSchema["properties"]["full"]["default"]
        is False
    )
    assert (
        by_name["golem_frida_load"].inputSchema["properties"]["spawn"]["default"]
        is True
    )
    assert (
        by_name["golem_static_analyze"].inputSchema["properties"]["background"][
            "default"
        ]
        is False
    )
    assert (
        by_name["golem_install"].inputSchema["properties"][
            "bypass_low_target_sdk_block"
        ]["default"]
        is False
    )


def test_mcp_ui_map_can_inspect_but_not_create_maps(tmp_path, monkeypatch):
    from golem import config
    from golem.ui_map import UIMapStore

    monkeypatch.setattr(config, "ARTIFACTS_DIR", tmp_path)
    UIMapStore.create("venice", "com.ai.venice")

    async def status():
        server = create_mcp_server()
        return await server.request_handlers[CallToolRequest](
            CallToolRequest(
                params={
                    "name": "golem_ui_map",
                    "arguments": {"name": "venice", "action": "status"},
                }
            )
        )

    result = asyncio.run(status())
    payload = json.loads(result.root.content[0].text)
    assert payload["states"] == 0
    assert payload["complete"] is False


def test_mcp_api_diff_validation_never_executes_the_plan():
    async def validate():
        server = create_mcp_server()
        result = await server.request_handlers[CallToolRequest](CallToolRequest(params={
            "name": "golem_api_diff",
            "arguments": {
                "session": "local-api",
                "action": "validate",
                "plan": {
                    "schema_version": 1,
                    "id": "authz-read",
                    "request": {
                        "id": "record",
                        "method": "GET",
                        "url": "http://127.0.0.1:8080/record",
                        "headers": {"Authorization": "Bearer ${secret.token}"},
                    },
                    "principals": {
                        "owner": {"secrets": {"token": {"provider": "env", "key": "OWNER_TOKEN"}}},
                        "other": {"secrets": {"token": {"provider": "env", "key": "OTHER_TOKEN"}}},
                    },
                    "cases": [{
                        "id": "other",
                        "control_principal": "owner",
                        "mutation": {"dimension": "principal", "value": "other"},
                    }],
                },
            },
        }))
        return result.root.content[0].text

    import json

    payload = json.loads(asyncio.run(validate()))
    assert payload["validated"] is True
    assert payload["executed"] is False
    assert payload["required_secret_env_keys"] == ["OTHER_TOKEN", "OWNER_TOKEN"]


def test_mcp_benchmark_validates_public_scenario_without_truth_or_execution():
    scenario = {
        "schema_version": 1,
        "id": "mcp-offline-v1",
        "revision": 1,
        "track": "harness_coverage",
        "title": "MCP benchmark validation",
        "description": "Validate a public device-free benchmark scenario.",
        "fixture": {
            "id": "fixture",
            "bundle_id": "bundle-v1",
            "bundle_sha256": "a" * 64,
            "package": "com.example.fixture",
            "artifacts": [
                {"id": "apk", "kind": "apk", "path": "fixture.apk", "sha256": "b" * 64}
            ],
        },
        "environment": {
            "network": "offline",
            "api_level": 35,
            "abi": "x86_64",
            "device_profile": "pixel-7",
            "locale": "en-US",
            "clean_snapshot": True,
            "loopback_only": True,
        },
        "budgets": {"wall_seconds": 30, "max_operations": 10, "max_evidence_bytes": 1024},
        "capabilities": [{"name": "static_analysis", "adapter": "jadx", "required": True}],
    }

    async def validate(arguments):
        server = create_mcp_server()
        result = await server.request_handlers[CallToolRequest](CallToolRequest(params={
            "name": "golem_benchmark",
            "arguments": arguments,
        }))
        return json.loads(result.root.content[0].text)

    payload = asyncio.run(validate({"action": "validate_scenario", "scenario": scenario}))
    assert payload["validated"] is True
    assert payload["executed"] is False
    assert payload["verdict"] is None

    async def refuse_truth():
        server = create_mcp_server()
        result = await server.request_handlers[CallToolRequest](CallToolRequest(params={
            "name": "golem_benchmark",
            "arguments": {
                "action": "validate_scenario", "scenario": scenario,
                "truth": {"secret": True},
            },
        }))
        return result.root.content[0].text

    assert "Additional properties are not allowed" in asyncio.run(refuse_truth())


def test_mcp_atlas_search_and_gap_analysis_are_data_only():
    async def call(arguments):
        server = create_mcp_server()
        result = await server.request_handlers[CallToolRequest](
            CallToolRequest(
                params={"name": "golem_exploit_atlas", "arguments": arguments}
            )
        )
        return json.loads(result.root.content[0].text)

    found = asyncio.run(
        call(
            {
                "action": "search",
                "query": "intent redirection",
                "surfaces": ["activity"],
            }
        )
    )
    assert found["patterns"][0]["id"] == "android.intent-redirection"
    assert found["verdict"] is None

    gaps = asyncio.run(
        call(
            {
                "action": "gaps",
                "pattern_ids": ["android.dynamic-code-substitution"],
            }
        )
    )
    assert gaps["missing_capabilities"] == [
        "dynamic_code_trace",
        "state_differential",
    ]
    assert gaps["verdict"] is None


def test_mcp_static_coverage_returns_bounded_neutral_source_slice(tmp_path):
    from types import SimpleNamespace
    import zipfile

    from golem.coverage import CoverageLedger, build_static_coverage

    apk = tmp_path / "target.apk"
    with zipfile.ZipFile(apk, "w") as archive:
        archive.writestr("classes.dex", b"dex\n035\x00")
    root = tmp_path / "analysis"
    source = root / "jadx" / "sources" / "com" / "example" / "Target.java"
    source.parent.mkdir(parents=True)
    source.write_text("class Target {\n  void run() {}\n}\n")
    analysis = SimpleNamespace(
        package_name="com.example",
        version="1",
        stages=[
            {"name": "apktool", "status": "ok"},
            {"name": "source-scan", "status": "ok"},
        ],
        native_analysis=[],
        activities=[],
        services=[],
        receivers=[],
        providers=[],
        endpoints=[],
    )
    database, _ = build_static_coverage([apk], root, analysis)
    with CoverageLedger(database) as ledger:
        item_id = ledger.query(kind="source_file")["items"][0]["id"]

    async def call(arguments):
        server = create_mcp_server()
        result = await server.request_handlers[CallToolRequest](CallToolRequest(params={
            "name": "golem_static_coverage",
            "arguments": arguments,
        }))
        return json.loads(result.root.content[0].text)

    payload = asyncio.run(call({
        "database": str(database),
        "action": "slice",
        "item_id": item_id,
        "start_line": 2,
        "line_count": 1,
    }))
    assert payload["text"] == "  void run() {}"
    assert payload["verdict"] is None


def test_mcp_account_lab_can_request_but_not_resolve_operator_gate(
    tmp_path, monkeypatch
):
    from golem import config
    from golem.account_lab import AccountLabStore

    monkeypatch.setattr(config, "ARTIFACTS_DIR", tmp_path)
    AccountLabStore.create_from_dict({
        "version": 1,
        "name": "two-users",
        "package": "com.example.target",
        "accounts": [
            {
                "alias": "alice",
                "session": "alice-session",
                "role": "owner",
                "credential_env_keys": ["ALICE_EMAIL"],
            },
            {
                "alias": "bob",
                "session": "bob-session",
                "role": "other user",
                "credential_env_keys": ["BOB_EMAIL"],
            },
        ],
    })

    async def call(arguments):
        server = create_mcp_server()
        result = await server.request_handlers[CallToolRequest](CallToolRequest(params={
            "name": "golem_account_lab",
            "arguments": arguments,
        }))
        return json.loads(result.root.content[0].text)

    gate = asyncio.run(call({
        "name": "two-users",
        "action": "request_gate",
        "alias": "alice",
        "kind": "captcha",
        "prompt": "Complete the CAPTCHA in the alice session.",
    }))
    assert gate["status"] == "pending"
    status = asyncio.run(call({"name": "two-users", "action": "status"}))
    assert status["pending_gates"] == 1

    async def list_tools():
        server = create_mcp_server()
        result = await server.request_handlers[ListToolsRequest](ListToolsRequest())
        return {tool.name: tool for tool in result.root.tools}

    tools = asyncio.run(list_tools())
    assert "resolve_gate" not in tools["golem_account_lab"].inputSchema["properties"][
        "action"
    ]["enum"]
