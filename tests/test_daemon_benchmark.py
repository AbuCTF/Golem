from __future__ import annotations

import asyncio

import pytest

from golem.daemon import Daemon
from golem.errors import GolemError


def _scenario():
    return {
        "schema_version": 1,
        "id": "daemon-benchmark-v1",
        "revision": 1,
        "track": "harness_coverage",
        "title": "Daemon benchmark validation",
        "description": "Validate a public offline benchmark contract.",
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


def test_daemon_benchmark_validation_has_no_execution_or_verdict():
    payload = asyncio.run(Daemon()._rpc_benchmark({
        "action": "validate_scenario", "scenario": _scenario()
    }))
    assert payload["validated"] is True
    assert payload["executed"] is False
    assert payload["verdict"] is None


def test_daemon_benchmark_rejects_private_truth_input():
    with pytest.raises(GolemError) as failure:
        asyncio.run(Daemon()._rpc_benchmark({
            "action": "validate_scenario", "scenario": _scenario(), "truth": {}
        }))
    assert failure.value.code == "benchmark_action_invalid"
