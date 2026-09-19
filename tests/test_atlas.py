from __future__ import annotations

import json

import pytest

from golem.atlas import (
    GOLEM_SUPPORTED_CAPABILITIES,
    ExploitAtlas,
    ExploitPattern,
    ReproductionManifest,
    load_pattern_directory,
)
from golem.atlas_seed import builtin_atlas, builtin_patterns
from golem.errors import GolemError


def _reproduction() -> dict[str, object]:
    return {
        "schema_version": 1,
        "id": "repro.finding-1",
        "finding_id": "finding-1",
        "pattern_ids": ["android.intent-redirection"],
        "target_package": "com.example.target",
        "target_version": "42 (1.2.3)",
        "target_artifact_sha256s": ["a" * 64],
        "scope_reference": "scope.md",
        "scope_sha256": "b" * 64,
        "environment_summary": "Offline emulator API 35 with a clean checkpoint.",
        "preconditions": ["The separately signed fixture is installed."],
        "experiment_ids": ["experiment.attack"],
        "control_experiment_ids": ["experiment.control"],
        "reproduction_summary": "Replay the typed input, reset, then run the control.",
        "impact_summary": "The target performs a concrete unauthorized action.",
        "limitations": ["No production service was contacted."],
        "artifacts": [
            {
                "id": "evidence.attack",
                "kind": "event_log",
                "path": "evidence/attack.json",
                "sha256": "c" * 64,
            }
        ],
    }


def test_builtin_atlas_is_deterministic_and_source_attributed():
    first = builtin_atlas()
    second = builtin_atlas()

    assert first.summary() == second.summary()
    assert first.summary()["patterns"] == 10
    assert first.summary()["verdict"] is None
    for pattern in builtin_patterns():
        assert pattern.sources
        assert all(source.url.startswith("https://") for source in pattern.sources)
        assert len(pattern.digest) == 64


def test_search_is_bounded_filtered_and_neutral():
    result = builtin_atlas().search(
        "native bridge", surfaces=["webview"], attacker_model="remote_content"
    )

    assert result["total_matches"] == 1
    assert result["patterns"][0]["id"] == "android.webview-origin-to-native-bridge"
    assert result["verdict"] is None

    with pytest.raises(GolemError, match="between 1 and 20"):
        builtin_atlas().search("", limit=21)


def test_gap_analysis_reports_missing_runtime_capabilities_without_a_verdict():
    result = builtin_atlas().gaps(
        GOLEM_SUPPORTED_CAPABILITIES,
        pattern_ids=["android.dynamic-code-substitution"],
    )

    assert result["missing_capabilities"] == [
        "dynamic_code_trace",
        "state_differential",
    ]
    assert result["patterns"][0]["covered"] is False
    assert result["verdict"] is None


def test_pattern_parser_rejects_unknown_fields_duplicate_json_and_insecure_sources():
    document = builtin_patterns()[0].to_dict()
    document["unknown"] = True
    with pytest.raises(GolemError, match="unexpected fields"):
        ExploitPattern.from_dict(document)

    raw = json.dumps(builtin_patterns()[0].to_dict())
    duplicate = raw[:-1] + ',"title":"duplicate"}'
    with pytest.raises(GolemError, match="duplicate field"):
        ExploitPattern.parse(duplicate)

    document = builtin_patterns()[0].to_dict()
    document["sources"][0]["url"] = "http://example.test/report"
    with pytest.raises(GolemError, match="HTTPS source"):
        ExploitPattern.from_dict(document)


def test_reproduction_manifest_is_hash_bound_data_not_an_execution_recipe():
    manifest = ReproductionManifest.from_dict(_reproduction())

    assert (
        manifest.digest
        == ReproductionManifest.parse(json.dumps(_reproduction())).digest
    )
    assert manifest.control_experiment_ids == ("experiment.control",)
    assert manifest.artifacts[0].path == "evidence/attack.json"


def test_reproduction_manifest_requires_separate_attack_and_control_runs():
    document = _reproduction()
    document["control_experiment_ids"] = ["experiment.attack"]

    with pytest.raises(GolemError, match="must be disjoint"):
        ReproductionManifest.from_dict(document)


@pytest.mark.parametrize(
    "path", ["../evidence.json", "/tmp/evidence.json", r"C:\\evidence.json"]
)
def test_reproduction_manifest_rejects_unconfined_artifact_paths(path):
    document = _reproduction()
    document["artifacts"][0]["path"] = path

    with pytest.raises(GolemError, match="confined relative path"):
        ReproductionManifest.from_dict(document)


def test_local_pattern_directory_is_non_recursive_and_rejects_symlinks(tmp_path):
    atlas_dir = tmp_path / "atlas"
    atlas_dir.mkdir()
    pattern = builtin_patterns()[0]
    (atlas_dir / "pattern.json").write_text(json.dumps(pattern.to_dict()))
    (atlas_dir / "notes.txt").write_text("ignored")

    loaded = load_pattern_directory(atlas_dir)
    assert [item.id for item in loaded] == [pattern.id]
    assert ExploitAtlas(loaded).summary()["patterns"] == 1

    (atlas_dir / "linked.json").symlink_to(atlas_dir / "pattern.json")
    with pytest.raises(GolemError, match="non-symlink"):
        load_pattern_directory(atlas_dir)
