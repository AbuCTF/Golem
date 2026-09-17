from __future__ import annotations

import asyncio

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

    assert len(tools) == len(by_name) == 47

    expected = {
        "golem_doctor",
        "golem_play_pull",
        "golem_static_analyze",
        "golem_target_prepare",
        "golem_install",
        "golem_app_info",
        "golem_deeplink",
        "golem_logcat",
        "golem_checkpoint",
        "golem_frida_load",
        "golem_frida_processes",
        "golem_experiment",
        "golem_research_graph",
        "golem_scope_policy",
        "golem_ipc_probe",
        "golem_api_diff",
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
