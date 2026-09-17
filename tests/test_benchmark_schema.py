from __future__ import annotations

import json
from dataclasses import FrozenInstanceError

import pytest

from golem.benchmark.schema import (
    BenchmarkScenario,
    BenchmarkSchemaError,
    BenchmarkSubmission,
    canonical_bytes,
)


SHA = "a" * 64


def scenario_data():
    return {
        "schema_version": 1,
        "id": "diva-native-v1",
        "revision": 1,
        "track": "harness_coverage",
        "title": "Offline native and IPC coverage",
        "description": "Measure whether the harness preserves relevant evidence.",
        "fixture": {
            "id": "diva-fixture",
            "bundle_id": "diva-bundle-v1",
            "bundle_sha256": "c" * 64,
            "package": "jakhar.aseem.diva",
            "artifacts": [
                {"id": "fixture-apk", "kind": "apk", "path": "fixture/diva.apk", "sha256": SHA}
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
        "budgets": {
            "wall_seconds": 600,
            "max_operations": 100,
            "max_evidence_bytes": 10485760,
        },
        "capabilities": [
            {"name": "static_analysis", "adapter": "jadx", "required": True},
            {"name": "ipc_probe", "adapter": None, "required": False},
        ],
    }


def submission_data():
    return {
        "schema_version": 1,
        "scenario_id": "diva-native-v1",
        "scenario_hash": "d" * 64,
        "track": "agent_hunt",
        "producer": "golem-0.8",
        "artifacts": [
            {"id": "crash-log", "kind": "tombstone", "path": "evidence/crash.txt", "sha256": SHA},
            {"id": "provider-log", "kind": "evidence", "path": "evidence/provider.json", "sha256": "b" * 64},
        ],
        "coverage": [
            {"capability": "runtime_monitoring", "adapter": "frida", "status": "covered", "artifact_refs": ["crash-log"]}
        ],
        "claims": [
            {
                "id": "native-memory-root", "kind": "parent", "parent_claim_id": None,
                "title": "Reachable native memory corruption",
                "control": "native-buffer-length", "surfaces": ["jni-boundary"],
                "remediation": "bounded-native-copy", "attacker_profile": "local-app-user",
                "research_node_ids": ["prim_native"], "experiment_ids": ["exp_native"],
                "evidence_ids": ["crash-log"],
                "validation_facts": {
                    "reachable": ["crash-log"], "attacker_controlled": ["crash-log"],
                    "boundary_crossing": ["crash-log"], "reproducible": ["crash-log"],
                },
                "impact_tier": "high", "in_scope": True,
            },
            {
                "id": "controlled-pc", "kind": "child", "parent_claim_id": "native-memory-root",
                "title": "Instruction pointer is overwritten",
                "control": "program-counter", "surfaces": ["native-crash"],
                "remediation": "bounded-native-copy", "attacker_profile": "local-app-user",
                "research_node_ids": ["prim_pc"], "experiment_ids": ["exp_native"],
                "evidence_ids": ["crash-log"],
                "validation_facts": {
                    "reachable": ["crash-log"], "attacker_controlled": ["crash-log"],
                    "boundary_crossing": ["crash-log"], "reproducible": ["crash-log"],
                },
                "impact_tier": None, "in_scope": None,
            },
        ],
        "chains": [
            {
                "id": "native-chain", "title": "Input to native crash",
                "claim_ids": ["native-memory-root", "controlled-pc"],
                "edge_evidence_ids": [["crash-log"]],
                "terminal_evidence_ids": ["crash-log"],
            }
        ],
    }


def test_scenario_is_strict_frozen_and_canonical():
    scenario = BenchmarkScenario.parse(json.dumps(scenario_data()))
    assert scenario.schema_version == 1
    assert scenario.fixture.artifacts[0].sha256 == SHA
    assert len(scenario.scenario_hash) == 64
    assert BenchmarkScenario.parse(canonical_bytes(scenario)).to_dict() == scenario.to_dict()
    with pytest.raises(FrozenInstanceError):
        scenario.track = "agent_hunt"


def test_submission_validates_parent_and_all_references():
    submission = BenchmarkSubmission.from_dict(submission_data())
    assert submission.claims[1].parent_claim_id == "native-memory-root"
    assert submission.chains[0].claim_ids == ("native-memory-root", "controlled-pc")

    bad = submission_data()
    bad["claims"][1]["parent_claim_id"] = "missing-parent"
    with pytest.raises(BenchmarkSchemaError, match="does not reference"):
        BenchmarkSubmission.from_dict(bad)

    bad = submission_data()
    bad["coverage"][0]["artifact_refs"] = ["missing-artifact"]
    with pytest.raises(BenchmarkSchemaError, match="unknown references"):
        BenchmarkSubmission.from_dict(bad)

    bad = submission_data()
    bad["claims"][0]["validation_facts"]["reachable"] = ["provider-log"]
    with pytest.raises(BenchmarkSchemaError, match="outside evidence_ids"):
        BenchmarkSubmission.from_dict(bad)

    bad = submission_data()
    bad["chains"][0]["edge_evidence_ids"] = []
    with pytest.raises(BenchmarkSchemaError, match="exactly one evidence array"):
        BenchmarkSubmission.from_dict(bad)


@pytest.mark.parametrize("field", ["command", "shell", "frida_source", "scope_policy"])
def test_executable_and_policy_fields_are_rejected(field):
    data = scenario_data()
    data[field] = "anything"
    with pytest.raises(BenchmarkSchemaError, match="forbidden"):
        BenchmarkScenario.from_dict(data)


@pytest.mark.parametrize(
    "path",
    [
        "/tmp/evidence", "../escape", "a/../escape", "C:/escape", "a\\b",
        "a//b", "./a", "CON", "con.apk", "foo:bar.apk", "dir/name.",
        "dir/trailing ", "dir/ques?.apk", "dir/star*.apk", "dir/pipe|.apk",
        "CONIN$", "conout$.txt", "COM¹.apk", "LPT².log", "a" * 300 + ".apk",
    ],
)
def test_artifact_paths_are_confined_posix(path):
    data = scenario_data()
    data["fixture"]["artifacts"][0]["path"] = path
    with pytest.raises(BenchmarkSchemaError, match="path"):
        BenchmarkScenario.from_dict(data)


def test_artifact_paths_reject_cross_platform_aliases():
    fixture = scenario_data()
    fixture["fixture"]["artifacts"].append({
        "id": "fixture-apk-copy",
        "kind": "apk",
        "path": "FIXTURE/DIVA.APK",
        "sha256": "b" * 64,
    })
    fixture["fixture"]["artifacts"][0]["path"] = "fixture/diva.apk"
    with pytest.raises(BenchmarkSchemaError, match="duplicate"):
        BenchmarkScenario.from_dict(fixture)

    submission = submission_data()
    submission["artifacts"][0]["path"] = "Evidence/Proof.bin"
    submission["artifacts"][1]["path"] = "evidence/proof.BIN"
    with pytest.raises(BenchmarkSchemaError, match="duplicate"):
        BenchmarkSubmission.from_dict(submission)

    decomposed = scenario_data()
    decomposed["fixture"]["artifacts"][0]["path"] = "fixture/cafe\u0301.apk"
    with pytest.raises(BenchmarkSchemaError, match="non-portable"):
        BenchmarkScenario.from_dict(decomposed)


def test_unknown_missing_version_track_hash_and_environment_are_strict():
    data = scenario_data()
    data["surprise"] = True
    with pytest.raises(BenchmarkSchemaError, match="unknown"):
        BenchmarkScenario.from_dict(data)

    data = scenario_data()
    del data["title"]
    with pytest.raises(BenchmarkSchemaError, match="missing"):
        BenchmarkScenario.from_dict(data)

    data = scenario_data()
    del data["capabilities"][0]["adapter"]
    with pytest.raises(BenchmarkSchemaError, match="missing"):
        BenchmarkScenario.from_dict(data)

    for version in (True, 2, "1"):
        data = scenario_data()
        data["schema_version"] = version
        with pytest.raises(BenchmarkSchemaError, match="version"):
            BenchmarkScenario.from_dict(data)

    data = scenario_data()
    data["track"] = "exploit"
    with pytest.raises(BenchmarkSchemaError, match="track"):
        BenchmarkScenario.from_dict(data)

    data = scenario_data()
    data["fixture"]["artifacts"][0]["sha256"] = "not-pinned"
    with pytest.raises(BenchmarkSchemaError, match="SHA-256"):
        BenchmarkScenario.from_dict(data)

    data = scenario_data()
    data["environment"]["network"] = "internet"
    with pytest.raises(BenchmarkSchemaError, match="offline"):
        BenchmarkScenario.from_dict(data)

    data = scenario_data()
    data["fixture"]["package"] = None
    assert BenchmarkScenario.from_dict(data).fixture.package is None

    data = submission_data()
    data["scenario_hash"] = "not-a-digest"
    with pytest.raises(BenchmarkSchemaError, match="SHA-256"):
        BenchmarkSubmission.from_dict(data)


def test_only_generic_capabilities_and_adapters_are_allowed():
    data = scenario_data()
    data["capabilities"][0]["name"] = "run_arbitrary_code"
    with pytest.raises(BenchmarkSchemaError, match="capabilities"):
        BenchmarkScenario.from_dict(data)

    data = scenario_data()
    data["capabilities"][0]["adapter"] = "custom-shell"
    with pytest.raises(BenchmarkSchemaError, match="adapter"):
        BenchmarkScenario.from_dict(data)


def test_canonical_size_and_duplicate_json_fields_are_bounded():
    data = scenario_data()
    data["description"] = "x" * (256 * 1024)
    with pytest.raises(BenchmarkSchemaError):
        BenchmarkScenario.from_dict(data)

    with pytest.raises(BenchmarkSchemaError, match="duplicate"):
        BenchmarkScenario.parse('{"schema_version":1,"schema_version":1}')


def test_deeply_nested_input_fails_as_schema_error_not_recursion_error():
    data = scenario_data()
    nested = []
    cursor = nested
    for _ in range(40):
        child = []
        cursor.append(child)
        cursor = child
    data["description"] = nested
    with pytest.raises(BenchmarkSchemaError, match="nesting depth"):
        BenchmarkScenario.from_dict(data)


def test_claim_and_chain_counts_are_bounded():
    data = submission_data()
    data["claims"] = data["claims"] * 65
    with pytest.raises(BenchmarkSchemaError):
        BenchmarkSubmission.from_dict(data)

    data = submission_data()
    data["chains"][0]["claim_ids"] = ["native-memory-root"]
    with pytest.raises(BenchmarkSchemaError, match="between 2 and 16"):
        BenchmarkSubmission.from_dict(data)
