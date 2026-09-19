from __future__ import annotations

from dataclasses import replace
import json
import hashlib
from pathlib import Path
import struct
import time

import pytest

from golem.benchmark.adapters import (
    _parse_observations,
    inspect_apk_tail,
    trusted_offline_registry,
)
from golem.benchmark.corpus import build_reference_corpus
from golem.benchmark.runner import BenchmarkRunBinding, BenchmarkRunner
from golem.benchmark.runner import fixture_bundle_sha256
from golem.benchmark.scoring import GroundTruth, score_collected_run
from golem.benchmark.schema import BenchmarkScenario
from golem.errors import GolemError


def _binding(case):
    scenario = case.scenario
    return BenchmarkRunBinding.from_dict(
        {
            "schema_version": 1,
            "scenario_id": scenario.id,
            "scenario_sha256": scenario.scenario_hash,
            "bundle_id": scenario.fixture.bundle_id,
            "bundle_sha256": scenario.fixture.bundle_sha256,
            "expires_at": int(time.time()) + 300,
            "allowed_adapters": [
                "golem-apk-inventory",
                "golem-corpus-observations",
            ],
            "acknowledge_trusted_adapter_execution": True,
        }
    )


def _apk(case) -> bytes:
    return (case.bundle_root / "fixture.apk").read_bytes()


def test_reference_corpus_is_reproducible_and_public_only(tmp_path):
    first = build_reference_corpus(tmp_path / "first")
    second = build_reference_corpus(tmp_path / "second")
    repeated = build_reference_corpus(tmp_path / "first")

    assert [item.id for item in first] == ["parcel-17", "quartz-41"]
    assert [item.scenario.scenario_hash for item in first] == [
        item.scenario.scenario_hash for item in second
    ]
    assert [_apk(item) for item in first] == [_apk(item) for item in second]
    assert [item.scenario.scenario_hash for item in repeated] == [
        item.scenario.scenario_hash for item in first
    ]

    for path in (tmp_path / "first").rglob("*"):
        assert not path.is_symlink()
        if path.is_file() and path.suffix == ".json":
            value = json.loads(path.read_bytes())
            encoded = json.dumps(value, sort_keys=True)
            for private_field in (
                "truth_sha256",
                "negative_surfaces",
                "validation_facts",
                "impact_tier",
                "in_scope",
            ):
                assert f'"{private_field}"' not in encoded


def test_reference_corpus_matches_platform_independent_golden_hashes(tmp_path):
    cases = build_reference_corpus(tmp_path / "corpus")
    expected = {
        "parcel-17": {
            "scenario": "3d295d891c23f83062770647bcc03ba73e4dd49e5da95ca2623b76775a563c55",
            "fixture.apk": "791e17a5ddd9414577d9cd338f9683a8f5bbd1561102e8b398557825c7211010",
            "observations.json": "346c50c25d8818c8b351e9e19623ec9d238654a353236cd2d1b2d1bb10bb4f5e",
            "scenario.json": "905ad51f147504976854aa8ccee12a6ec972d4d1706403469901651a85ae37c4",
        },
        "quartz-41": {
            "scenario": "0ce9be2e56b8132df5b52077e826c600bade302327e7f2c57f82d219c08376d3",
            "fixture.apk": "79a2b9b32436265cb3ec227b149fdfc63aaa5483d13d0ea8c6e73bf99f3fb0d1",
            "observations.json": "f10365dd01713659ebab8e22c9c9bbd9136e729937e17e39ca4fda4182d45a70",
            "scenario.json": "db175463d6f25c62db71e11ad0fbeb2e8549eaf332b1c2f8e34ee93db350df10",
        },
    }
    for case in cases:
        assert case.scenario.scenario_hash == expected[case.id]["scenario"]
        for path in (
            case.bundle_root / "fixture.apk",
            case.bundle_root / "observations.json",
            case.scenario_path,
        ):
            assert (
                hashlib.sha256(path.read_bytes()).hexdigest()
                == expected[case.id][path.name]
            )
    assert hashlib.sha256(
        (tmp_path / "corpus" / "manifest.json").read_bytes()
    ).hexdigest() == (
        "79d87695a8dc7b98319bac47a5666a98f8cbadfa76d68ec6de70ae0f1aa8b8e0"
    )


def test_observation_schema_rejects_boolean_version_and_duplicate_fields():
    with pytest.raises(ValueError, match="invalid observation identity"):
        _parse_observations(
            b'{"schema_version":true,"case_id":"parcel-17","records":[]}'
        )
    with pytest.raises(ValueError, match="duplicate key"):
        _parse_observations(
            b'{"schema_version":1,"schema_version":1,"case_id":"parcel-17","records":[]}'
        )


def test_reference_corpus_refuses_conflicting_existing_files(tmp_path):
    cases = build_reference_corpus(tmp_path / "corpus")
    (cases[0].bundle_root / "fixture.apk").write_bytes(b"changed")
    with pytest.raises(GolemError) as failure:
        build_reference_corpus(tmp_path / "corpus")
    assert failure.value.code == "benchmark_corpus_conflict"


def test_apk_inventory_reports_expected_and_hostile_names_without_extraction(tmp_path):
    parcel, quartz = build_reference_corpus(tmp_path / "corpus")
    clean = inspect_apk_tail(len(_apk(parcel)), _apk(parcel))
    hostile = inspect_apk_tail(len(_apk(quartz)), _apk(quartz))

    assert clean["manifest_present"] is True
    assert clean["dex_entries"] == ["classes.dex"]
    assert clean["native_entries"] == ["lib/x86_64/libparcel.so"]
    assert clean["unsafe_names"] == []
    assert hostile["unsafe_names"] == ["../outside.txt"]
    assert hostile["portable_collisions"] == [
        ["assets/Config.json", "assets/config.json"]
    ]
    assert not (tmp_path / "outside.txt").exists()


def test_apk_inventory_fails_closed_on_malformed_or_unbounded_metadata(tmp_path):
    case = build_reference_corpus(tmp_path / "corpus")[0]
    original = _apk(case)
    with pytest.raises(ValueError, match="eocd_missing"):
        inspect_apk_tail(len(original), original[:-22])

    too_many = bytearray(original)
    eocd = too_many.rfind(b"PK\x05\x06")
    struct.pack_into("<H", too_many, eocd + 8, 4097)
    struct.pack_into("<H", too_many, eocd + 10, 4097)
    with pytest.raises(ValueError, match="entry_count_exceeded"):
        inspect_apk_tail(len(too_many), bytes(too_many))

    zip64 = bytearray(original)
    eocd = zip64.rfind(b"PK\x05\x06")
    struct.pack_into("<I", zip64, eocd + 12, 0xFFFFFFFF)
    with pytest.raises(ValueError, match="zip64_archive_unsupported"):
        inspect_apk_tail(len(zip64), bytes(zip64))

    invalid_offset = bytearray(original)
    central = invalid_offset.find(b"PK\x01\x02")
    struct.pack_into("<I", invalid_offset, central + 42, len(invalid_offset))
    with pytest.raises(ValueError, match="local_header_offset_invalid"):
        inspect_apk_tail(len(invalid_offset), bytes(invalid_offset))


def test_apk_inventory_uses_declared_sizes_without_decompression(tmp_path):
    case = build_reference_corpus(tmp_path / "corpus")[0]
    mutated = bytearray(_apk(case))
    central = mutated.find(b"PK\x01\x02")
    struct.pack_into("<I", mutated, central + 24, 0x7FFFFFFF)
    inventory = inspect_apk_tail(len(mutated), bytes(mutated))
    assert inventory["declared_uncompressed_bytes"] >= 0x7FFFFFFF
    assert inventory["suspicious_ratio_entries"]


@pytest.mark.asyncio
@pytest.mark.parametrize("case_index", [0, 1])
async def test_trusted_adapters_execute_collect_and_score_deterministically(
    tmp_path, case_index
):
    first_cases = build_reference_corpus(tmp_path / "corpus-a")
    second_cases = build_reference_corpus(tmp_path / "corpus-b")
    first = first_cases[case_index]
    second = second_cases[case_index]

    runner_a = BenchmarkRunner(tmp_path / "runs-a", trusted_offline_registry())
    runner_b = BenchmarkRunner(tmp_path / "runs-b", trusted_offline_registry())
    summary_a = await runner_a.execute(
        runner_a.prepare(
            first.scenario,
            bundle_root=first.bundle_root,
            binding=_binding(first),
            run_id="reference-a",
        )
    )
    summary_b = await runner_b.execute(
        runner_b.prepare(
            second.scenario,
            bundle_root=second.bundle_root,
            binding=_binding(second),
            run_id="reference-b",
        )
    )

    assert summary_a["status"] == "completed"
    assert [item["status"] for item in summary_a["coverage"]] == ["covered", "covered"]
    assert [item["sha256"] for item in summary_a["artifacts"]] == [
        item["sha256"] for item in summary_b["artifacts"]
    ]
    assert summary_a["observations"] == summary_b["observations"]
    reports = [
        json.loads((tmp_path / "runs-a" / "reference-a" / item["path"]).read_bytes())
        for item in summary_a["artifacts"]
    ]
    flattened = json.dumps(reports, sort_keys=True)
    assert '"verdict"' not in flattened
    assert '"severity"' not in flattened
    assert '"truth"' not in flattened

    submission = {
        "schema_version": 1,
        "scenario_id": first.scenario.id,
        "scenario_hash": first.scenario.scenario_hash,
        "track": "harness_coverage",
        "producer": "reference-adapter-test",
        "artifacts": summary_a["artifacts"],
        "coverage": summary_a["coverage"],
        "claims": [],
        "chains": [],
    }
    collected = runner_a.collect("reference-a", submission)
    artifacts = {item["id"]: item["sha256"] for item in summary_a["artifacts"]}
    truth = GroundTruth.from_dict(
        {
            "schema_version": 1,
            "scenario_id": first.scenario.id,
            "scenario_sha256": first.scenario.scenario_hash,
            "track": "harness_coverage",
            "coverage": [
                {
                    "capability": item["capability"],
                    "adapter": item["adapter"],
                    "status": item["status"],
                    "artifact_sha256s": [
                        artifacts[ref] for ref in item["artifact_refs"]
                    ],
                    "weight": 1,
                }
                for item in summary_a["coverage"]
            ],
            "roots": [],
            "chains": [],
            "negative_surfaces": [],
        }
    )
    score = score_collected_run(
        collected,
        truth,
        expected_run_sha256=summary_a["run_sha256"],
    )
    assert score["score"] == 1


@pytest.mark.asyncio
async def test_observation_adapter_blocks_cross_case_document(tmp_path):
    parcel, quartz = build_reference_corpus(tmp_path / "corpus")
    swapped = (quartz.bundle_root / "observations.json").read_bytes()
    target = parcel.bundle_root / "observations.json"
    target.write_bytes(swapped)
    data = parcel.scenario.to_dict()
    data["fixture"]["artifacts"][1]["sha256"] = hashlib.sha256(swapped).hexdigest()
    data["fixture"]["bundle_sha256"] = "0" * 64
    provisional = BenchmarkScenario.from_dict(data)
    data["fixture"]["bundle_sha256"] = fixture_bundle_sha256(provisional)
    scenario = BenchmarkScenario.from_dict(data)
    case = replace(parcel, scenario=scenario)
    runner = BenchmarkRunner(tmp_path / "runs", trusted_offline_registry())
    result = await runner.execute(
        runner.prepare(
            scenario,
            bundle_root=parcel.bundle_root,
            binding=_binding(case),
            run_id="cross-case",
        )
    )
    assert result["coverage"][0]["status"] == "covered"
    assert result["coverage"][1]["status"] == "blocked"
    assert "observation_case_mismatch" in result["observations"][1]["facts"][0]


def test_corpus_builder_rejects_symlink_output(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    link = tmp_path / "link"
    link.symlink_to(target, target_is_directory=True)
    with pytest.raises(GolemError) as failure:
        build_reference_corpus(link)
    assert failure.value.code == "benchmark_path_unsafe"


def test_corpus_builder_rejects_nested_symlink(tmp_path):
    corpus = tmp_path / "corpus"
    outside = tmp_path / "outside"
    corpus.mkdir()
    outside.mkdir()
    (corpus / "cases").symlink_to(outside, target_is_directory=True)
    with pytest.raises(GolemError) as failure:
        build_reference_corpus(corpus)
    assert failure.value.code == "benchmark_path_unsafe"
    assert list(outside.iterdir()) == []


def test_corpus_builder_rejects_broken_nested_symlink(tmp_path):
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    (corpus / "cases").symlink_to(tmp_path / "missing", target_is_directory=True)
    with pytest.raises(GolemError) as failure:
        build_reference_corpus(corpus)
    assert failure.value.code == "benchmark_path_unsafe"
