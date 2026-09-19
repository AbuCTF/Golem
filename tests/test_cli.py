from __future__ import annotations

import argparse
import json
import sys

import pytest

from golem.cli import _capture_duration, main


@pytest.mark.parametrize(
    ("value", "expected"), [("0", 0.0), ("10.5", 10.5), ("3600", 3600.0)]
)
def test_capture_duration_accepts_bounded_values(value, expected):
    assert _capture_duration(value) == expected


@pytest.mark.parametrize("value", ["-1", "3600.1", "forever"])
def test_capture_duration_rejects_before_instrumentation(value):
    with pytest.raises(argparse.ArgumentTypeError):
        _capture_duration(value)


def test_api_diff_cli_validates_without_executing(tmp_path, monkeypatch, capsys):
    plan = {
        "schema_version": 1,
        "id": "cli-validation",
        "request": {
            "id": "read",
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
    }
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(plan))
    monkeypatch.setattr(
        sys,
        "argv",
        ["golem", "api-diff", "fixture", "validate", "--plan", str(path), "--json"],
    )

    main()

    payload = json.loads(capsys.readouterr().out)
    assert payload["validated"] is True
    assert payload["executed"] is False


def test_atlas_cli_retrieves_bounded_patterns_without_a_verdict(monkeypatch, capsys):
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "golem",
            "atlas",
            "search",
            "native bridge",
            "--surface",
            "webview",
            "--limit",
            "2",
        ],
    )

    main()

    payload = json.loads(capsys.readouterr().out)
    assert payload["returned"] == 1
    assert payload["patterns"][0]["id"] == "android.webview-origin-to-native-bridge"


def test_ui_map_cli_create_is_human_controlled_and_neutral(tmp_path, monkeypatch, capsys):
    from golem import config

    monkeypatch.setattr(config, "ARTIFACTS_DIR", tmp_path)
    monkeypatch.setattr(
        sys,
        "argv",
        ["golem", "ui-map", "create", "venice", "com.ai.venice"],
    )

    main()

    payload = json.loads(capsys.readouterr().out)
    assert payload["package"] == "com.ai.venice"
    assert payload["states"] == 0
    assert payload["complete"] is False
    assert payload["verdict"] is None
    assert payload["verdict"] is None



def test_benchmark_cli_validates_public_scenario_without_execution(tmp_path, monkeypatch, capsys):
    scenario = {
        "schema_version": 1,
        "id": "cli-benchmark-v1",
        "revision": 1,
        "track": "harness_coverage",
        "title": "CLI benchmark validation",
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
    path = tmp_path / "scenario.json"
    path.write_text(json.dumps(scenario))
    monkeypatch.setattr(
        sys, "argv", ["golem", "benchmark", "validate-scenario", str(path)]
    )

    main()

    payload = json.loads(capsys.readouterr().out)
    assert payload["validated"] is True
    assert payload["executed"] is False
    assert payload["verdict"] is None


def test_benchmark_cli_builds_and_runs_reference_corpus(tmp_path, monkeypatch, capsys):
    corpus = tmp_path / "corpus"
    monkeypatch.setattr(
        sys,
        "argv",
        ["golem", "benchmark", "corpus-build", str(corpus)],
    )
    main()
    built = json.loads(capsys.readouterr().out)
    assert [item["id"] for item in built["cases"]] == ["parcel-17", "quartz-41"]
    assert built["private_truth_included"] is False

    runs = tmp_path / "runs"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "golem",
            "benchmark",
            "run",
            str(corpus / "cases" / "parcel-17" / "scenario.json"),
            "--bundle-root",
            str(corpus / "cases" / "parcel-17" / "bundle"),
            "--root",
            str(runs),
            "--run-id",
            "cli-reference",
            "--acknowledge-trusted-adapters",
        ],
    )
    main()
    result = json.loads(capsys.readouterr().out)
    assert result["status"] == "completed"
    assert [item["status"] for item in result["coverage"]] == ["covered", "covered"]
    assert result["verdict"] is None


def test_benchmark_cli_requires_explicit_adapter_acknowledgement(tmp_path, monkeypatch):
    from golem.benchmark.corpus import build_reference_corpus

    case = build_reference_corpus(tmp_path / "corpus")[0]
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "golem",
            "benchmark",
            "run",
            str(case.scenario_path),
            "--bundle-root",
            str(case.bundle_root),
        ],
    )
    with pytest.raises(SystemExit) as failure:
        main()
    assert failure.value.code == 2


def test_benchmark_cli_auto_resolves_built_in_adapters(tmp_path, monkeypatch, capsys):
    from golem.benchmark.corpus import build_reference_corpus

    case = build_reference_corpus(tmp_path / "corpus")[0]
    data = case.scenario.to_dict()
    for capability in data["capabilities"]:
        capability["adapter"] = None
    scenario = tmp_path / "auto-scenario.json"
    scenario.write_text(json.dumps(data))
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "golem",
            "benchmark",
            "run",
            str(scenario),
            "--bundle-root",
            str(case.bundle_root),
            "--root",
            str(tmp_path / "runs"),
            "--run-id",
            "auto-adapters",
            "--acknowledge-trusted-adapters",
        ],
    )
    main()
    result = json.loads(capsys.readouterr().out)
    assert result["status"] == "completed"
    assert [item["adapter"] for item in result["coverage"]] == [
        "golem-apk-inventory",
        "golem-corpus-observations",
    ]


def test_benchmark_cli_scores_only_through_persisted_collection_verification(
    tmp_path, monkeypatch, capsys
):
    from golem.benchmark.runner import BenchmarkRunner

    run_hash = "2" * 64
    truth = {
        "schema_version": 1,
        "scenario_id": "cli-score-v1",
        "scenario_sha256": "1" * 64,
        "track": "harness_coverage",
        "coverage": [{
            "capability": "static_analysis",
            "adapter": None,
            "status": "unavailable",
            "artifact_sha256s": [],
            "weight": 1,
        }],
        "roots": [],
        "chains": [],
        "negative_surfaces": [],
    }
    collected = {
        "schema_version": 1,
        "run_sha256": run_hash,
        "submission": {
            "schema_version": 1,
            "scenario_id": "cli-score-v1",
            "scenario_hash": "1" * 64,
            "track": "harness_coverage",
            "producer": "cli-test",
            "artifacts": [],
            "coverage": [{
                "capability": "static_analysis",
                "adapter": None,
                "status": "unavailable",
                "artifact_refs": [],
            }],
            "claims": [],
            "chains": [],
        },
        "verdict": None,
    }
    truth_path = tmp_path / "truth.json"
    collected_path = tmp_path / "collected.json"
    runs = tmp_path / "runs"
    runs.mkdir()
    truth_path.write_text(json.dumps(truth))
    collected_path.write_text(json.dumps(collected))
    calls = []

    def verify_collection(self, run_id, supplied):
        calls.append((run_id, supplied))
        return supplied

    monkeypatch.setattr(BenchmarkRunner, "verify_collection", verify_collection)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "golem", "benchmark", "score", "--run-id", "run-one",
            "--root", str(runs), "--collected", str(collected_path),
            "--truth", str(truth_path),
        ],
    )

    main()

    payload = json.loads(capsys.readouterr().out)
    assert payload["score"] == 1
    assert calls == [("run-one", collected)]
