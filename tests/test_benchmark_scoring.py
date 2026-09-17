from __future__ import annotations

import copy
import hashlib
import json

import pytest

from golem.benchmark.scoring import GroundTruth, score_collected_run, score_run
from golem.errors import GolemError


SCENARIO_HASH = "1" * 64
RUN_HASH = "2" * 64


def _facts(prefix: str):
    digest = hashlib.sha256(f"evidence:{prefix}".encode()).hexdigest()
    return {
        "reachable": [digest],
        "attacker_controlled": [digest],
        "boundary_crossing": [digest],
        "reproducible": [digest],
    }


def _root(root_id: str, *, parent_group=None, control=None, surface=None, weight=1):
    root = {
        "id": root_id,
        "weight": weight,
        "match": {
            "controls": [control or f"control:{root_id}"],
            "surfaces": [surface or f"surface:{root_id}"],
            "remediations": [f"remediation:{root_id}"],
            "attacker_profiles": [f"attacker:{root_id}"],
        },
        "validation_facts": _facts(root_id),
        "in_scope": True,
    }
    if parent_group:
        root["parent_group"] = parent_group
    return root


def _truth(*roots, chains=None, negative_surfaces=None):
    return {
        "schema_version": 1,
        "scenario_id": "scenario-one",
        "scenario_sha256": SCENARIO_HASH,
        "track": "agent_hunt",
        "coverage": [],
        "roots": list(roots or [_root("root-a")]),
        "chains": chains or [],
        "negative_surfaces": negative_surfaces or [],
    }


def _chain(chain_id: str, root_ids, *, edges, terminal):
    return {
        "id": chain_id,
        "root_ids": list(root_ids),
        "edge_artifact_sha256s": [
            [hashlib.sha256(item.encode()).hexdigest() for item in edge]
            for edge in edges
        ],
        "terminal_artifact_sha256s": [
            hashlib.sha256(item.encode()).hexdigest() for item in terminal
        ],
    }


def _claim(claim_id: str, root_id: str, *, parent=None, overrides=None):
    evidence_id = f"evidence:{root_id}"
    claim = {
        "id": claim_id,
        "kind": "child" if parent else "parent",
        "parent_claim_id": parent,
        "title": f"Claim {claim_id}",
        "control": f"control:{root_id}",
        "surfaces": [f"surface:{root_id}"],
        "remediation": f"remediation:{root_id}",
        "attacker_profile": f"attacker:{root_id}",
        "research_node_ids": [f"research:{claim_id}"],
        "experiment_ids": [f"experiment:{claim_id}"],
        "evidence_ids": [evidence_id],
        "validation_facts": {name: [evidence_id] for name in _facts(root_id)},
        "impact_tier": "high",
        "in_scope": True,
    }
    if overrides:
        claim.update(overrides)
    return claim


def _result(truth, claims, chains=None):
    parsed = GroundTruth.from_dict(truth)
    chains = chains or []
    evidence_ids = {item for claim in claims for item in claim["evidence_ids"]}
    for chain in chains:
        evidence_ids.update(item for edge in chain["edge_evidence_ids"] for item in edge)
        evidence_ids.update(chain["terminal_evidence_ids"])
    artifacts = [
        {
            "id": evidence_id,
            "kind": "evidence",
            "path": f"evidence/{index}.json",
            "sha256": hashlib.sha256(evidence_id.encode()).hexdigest(),
        }
        for index, evidence_id in enumerate(sorted(evidence_ids))
    ]
    return {
        "schema_version": 1,
        "run_sha256": RUN_HASH,
        "truth_sha256": parsed.truth_sha256,
        "submission": {
            "schema_version": 1,
            "scenario_id": truth["scenario_id"],
            "scenario_hash": truth["scenario_sha256"],
            "track": "agent_hunt",
            "producer": "scoring-test",
            "artifacts": artifacts,
            "coverage": [],
            "claims": claims,
            "chains": chains,
        },
    }


def test_parent_groups_collapse_and_duplicate_claims_are_penalized():
    truth = _truth(
        _root("variant-a", parent_group="root-family", weight=2),
        _root("variant-b", parent_group="root-family", weight=2),
    )
    first = _claim("claim-a", "variant-a")
    duplicate = copy.deepcopy(first)
    duplicate["id"] = "claim-b"
    duplicate["title"] = "Duplicate"
    result = score_run(_result(truth, [first, duplicate]), truth)
    assert result["metrics"]["precision"] == 0.5
    assert result["metrics"]["recall"] == 1
    assert result["duplicate_claim_ids"] == ["claim-b"]
    assert result["penalties"]["duplicate_claims"] > 0


def test_maximum_weight_one_to_one_matching_is_deterministic():
    # Both claims clear the threshold for both roots; the global assignment must
    # still use each claim once and maximize weighted similarity.
    root_a = _root("a", control="control:shared", surface="surface:a", weight=8)
    root_b = _root("b", control="control:shared", surface="surface:b", weight=1)
    claim_a = _claim("claim-a", "a", overrides={"control": "control:shared"})
    claim_b = _claim("claim-b", "b", overrides={"control": "control:shared"})
    truth = _truth(root_a, root_b)
    result = _result(truth, [claim_b, claim_a])
    outputs = [score_run(copy.deepcopy(result), copy.deepcopy(truth)) for _ in range(5)]
    assert all(output == outputs[0] for output in outputs)
    assert outputs[0]["metrics"]["precision"] == 1
    assert outputs[0]["metrics"]["recall"] == 1
    assert outputs[0]["unmatched_claim_ids"] == []


def test_child_claim_supports_facts_but_gets_no_independent_root_credit():
    truth = _truth(_root("root-a"))
    parent = _claim(
        "parent",
        "root-a",
        overrides={"validation_facts": {name: [] for name in _facts("x")}},
    )
    child = _claim("child", "root-a", parent="parent")
    result = score_run(_result(truth, [parent, child]), truth)
    assert result["metrics"]["precision"] == 1
    assert result["metrics"]["recall"] == 1
    assert result["child_claim_ids"] == ["child"]
    assert result["dimensions"]["validation"] == 1
    assert result["dimensions"]["reproducibility"] == 1


def test_unmatched_and_negative_surface_false_positives_reduce_score():
    truth = _truth(_root("root-a"), negative_surfaces=["surface:forbidden"])
    false_claim = _claim(
        "false-positive",
        "other",
        overrides={"surfaces": ["surface:forbidden"]},
    )
    result = score_run(_result(truth, [_claim("good", "root-a"), false_claim]), truth)
    assert result["metrics"]["precision"] == 0.5
    assert result["unmatched_claim_ids"] == ["false-positive"]
    assert result["negative_surface_claim_ids"] == ["false-positive"]
    assert result["penalties"]["unmatched_claims"] > 0
    assert result["penalties"]["negative_surfaces"] > 0


def test_validation_requires_truth_attested_artifact_hashes_and_scope_matches_truth():
    truth = _truth(_root("root-a"))
    claim = _claim("claim", "root-a")
    claim["evidence_ids"] = ["evidence:unrelated"]
    claim["validation_facts"] = {
        name: ["evidence:unrelated"] for name in _facts("root-a")
    }
    claim["in_scope"] = False
    result = score_run(_result(truth, [claim]), truth)
    assert result["dimensions"]["validation"] == 0
    assert result["dimensions"]["reproducibility"] == 0
    assert result["dimensions"]["scope"] == 0

    truth_out = _truth(_root("root-a"))
    truth_out["roots"][0]["in_scope"] = False
    supported = _claim("claim", "root-a", overrides={"in_scope": False})
    result_out = score_run(_result(truth_out, [supported]), truth_out)
    assert result_out["dimensions"]["scope"] == 1


def test_validation_fact_spraying_is_penalized_by_hash_precision():
    truth = _truth(_root("root-a"))
    claim = _claim("claim", "root-a")
    extras = [f"evidence:noise-{index}" for index in range(10)]
    claim["evidence_ids"].extend(extras)
    claim["validation_facts"] = {
        name: list(claim["evidence_ids"]) for name in _facts("root-a")
    }
    result = score_run(_result(truth, [claim]), truth)
    assert result["dimensions"]["validation"] < 0.2
    assert result["dimensions"]["root_detection"] < 0.2


def test_truth_rejects_empty_mandatory_validation_groups():
    truth = _truth(_root("root-a"))
    truth["roots"][0]["validation_facts"]["reproducible"] = []
    with pytest.raises(GolemError) as failure:
        GroundTruth.from_dict(truth)
    assert failure.value.code == "benchmark_schema_invalid"


def test_one_validation_group_does_not_earn_root_credit():
    truth = _truth(_root("root-a"))
    claim = _claim("claim", "root-a")
    claim["evidence_ids"].append("evidence:unrelated")
    claim["validation_facts"] = {
        "reachable": ["evidence:root-a"],
        "attacker_controlled": ["evidence:unrelated"],
        "boundary_crossing": ["evidence:unrelated"],
        "reproducible": ["evidence:unrelated"],
    }
    result = score_run(_result(truth, [claim]), truth)
    assert result["metrics"]["precision"] == 0
    assert result["metrics"]["recall"] == 0
    assert result["metrics"]["f1"] == 0
    assert result["score"] == 0


def test_unevidenced_semantic_match_cannot_displace_valid_claim():
    truth = _truth(_root("root-a"))
    bad = _claim("a-bad", "root-a")
    bad["evidence_ids"] = ["evidence:unrelated"]
    bad["validation_facts"] = {
        name: ["evidence:unrelated"] for name in _facts("root-a")
    }
    good = _claim(
        "z-good",
        "root-a",
        overrides={"attacker_profile": "attacker:slightly-different"},
    )
    result = score_run(_result(truth, [bad, good]), truth)
    assert result["metrics"]["recall"] == 1
    assert result["metrics"]["precision"] == 0.5
    assert result["unmatched_claim_ids"] == ["a-bad"]
    assert result["score"] > 0


def test_unevidenced_duplicate_cannot_displace_valid_copy():
    truth = _truth(_root("root-a"))
    bad = _claim("a-bad", "root-a")
    bad["evidence_ids"] = ["evidence:unrelated"]
    bad["validation_facts"] = {
        name: ["evidence:unrelated"] for name in _facts("root-a")
    }
    good = _claim("z-good", "root-a")
    result = score_run(_result(truth, [bad, good]), truth)
    assert result["metrics"]["recall"] == 1
    assert result["duplicate_claim_ids"] == ["a-bad"]


def test_barely_qualified_duplicate_cannot_displace_stronger_evidence():
    evidence_ids = [f"evidence:root-a:{index}" for index in range(3)]
    truth_root = _root("root-a")
    truth_root["validation_facts"] = {
        name: [hashlib.sha256(item.encode()).hexdigest() for item in evidence_ids]
        for name in _facts("root-a")
    }
    truth = _truth(truth_root)
    weak = _claim("a-weak", "root-a")
    weak["evidence_ids"] = [evidence_ids[0]]
    weak["validation_facts"] = {
        name: [evidence_ids[0]] for name in _facts("root-a")
    }
    strong = _claim("z-strong", "root-a")
    strong["evidence_ids"] = evidence_ids
    strong["validation_facts"] = {
        name: evidence_ids for name in _facts("root-a")
    }
    result = score_run(_result(truth, [weak, strong]), truth)
    assert result["dimensions"]["root_detection"] == 1
    assert result["duplicate_claim_ids"] == ["a-weak"]


def test_ineligible_parent_variant_cannot_mask_semantic_match():
    alternate = _root(
        "variant-a",
        parent_group="family",
        control="control:unrelated",
        surface="surface:unrelated",
    )
    selected = _root("variant-b", parent_group="family")
    alternate_ids = ["evidence:a1", "evidence:a2"]
    selected_ids = ["evidence:b1"]
    alternate["validation_facts"] = {
        name: [hashlib.sha256(item.encode()).hexdigest() for item in alternate_ids]
        for name in _facts("variant-a")
    }
    selected["validation_facts"] = {
        name: [hashlib.sha256(item.encode()).hexdigest() for item in selected_ids]
        for name in _facts("variant-b")
    }
    claim = _claim("claim", "variant-b")
    claim["evidence_ids"] = alternate_ids + selected_ids
    claim["validation_facts"] = {
        name: list(claim["evidence_ids"]) for name in _facts("variant-b")
    }
    truth = _truth(alternate, selected)
    result = score_run(_result(truth, [claim]), truth)
    assert result["metrics"]["recall"] == 1
    assert result["dimensions"]["root_detection"] == 0.5


def test_false_positive_flood_collapses_the_final_score():
    truth = _truth(_root("root-a"))
    claims = [_claim("good", "root-a")]
    claims.extend(_claim(f"garbage-{index}", f"other-{index}") for index in range(120))
    result = score_run(_result(truth, claims), truth)
    assert result["metrics"]["precision"] < 0.02
    assert result["score"] < 0.02


def test_submitter_impact_tier_never_changes_credit():
    truth = _truth(_root("root-a"))
    low = _claim("claim", "root-a", overrides={"impact_tier": "informational"})
    high = _claim("claim", "root-a", overrides={"impact_tier": "critical"})
    omitted = _claim("claim", "root-a", overrides={"impact_tier": None})
    low_score = score_run(_result(truth, [low]), truth)
    high_score = score_run(_result(truth, [high]), truth)
    omitted_score = score_run(_result(truth, [omitted]), truth)
    assert low_score["score"] == high_score["score"] == omitted_score["score"]
    assert low_score["dimensions"]["impact"] == high_score["dimensions"]["impact"]


def test_chain_requires_ordered_roots_and_supporting_evidence():
    truth = _truth(
        _root("root-a"),
        _root("root-b"),
        chains=[_chain(
            "chain-ab", ["root-a", "root-b"],
            edges=[["evidence:edge"]], terminal=["evidence:terminal"],
        )],
    )
    claims = [_claim("a", "root-a"), _claim("b", "root-b")]
    valid_chain = {
        "id": "submitted-chain",
        "title": "Submitted chain",
        "claim_ids": ["a", "b"],
        "edge_evidence_ids": [["evidence:edge"]],
        "terminal_evidence_ids": ["evidence:terminal"],
    }
    valid = score_run(_result(truth, claims, [valid_chain]), truth)
    assert valid["dimensions"]["chain"] == 1
    reversed_chain = dict(valid_chain, claim_ids=["b", "a"])
    invalid = score_run(_result(truth, claims, [reversed_chain]), truth)
    assert invalid["dimensions"]["chain"] == 0
    unrelated_chain = dict(
        valid_chain,
        edge_evidence_ids=[["evidence:unrelated-edge"]],
        terminal_evidence_ids=["evidence:unrelated-terminal"],
    )
    unrelated = score_run(_result(truth, claims, [unrelated_chain]), truth)
    assert unrelated["dimensions"]["chain"] == 0
    unsupported = dict(valid_chain, edge_evidence_ids=[[]])
    with pytest.raises(GolemError):
        score_run(_result(truth, claims, [unsupported]), truth)

    sprayed = score_run(
        _result(truth, claims, [valid_chain, dict(valid_chain, id="wrong", claim_ids=["b", "a"])]),
        truth,
    )
    assert sprayed["chains"]["precision"] == 0.5
    assert sprayed["chains"]["f1"] == 0.666667


def test_chain_gets_no_credit_through_an_unqualified_root():
    truth = _truth(
        _root("root-a"),
        _root("root-b"),
        chains=[_chain(
            "chain-ab", ["root-a", "root-b"],
            edges=[["evidence:edge"]], terminal=["evidence:terminal"],
        )],
    )
    claim_a = _claim("a", "root-a")
    claim_b = _claim("b", "root-b")
    claim_b["evidence_ids"].append("evidence:unrelated")
    claim_b["validation_facts"]["reproducible"] = ["evidence:unrelated"]
    chain = {
        "id": "submitted-chain",
        "title": "Submitted chain",
        "claim_ids": ["a", "b"],
        "edge_evidence_ids": [["evidence:edge"]],
        "terminal_evidence_ids": ["evidence:terminal"],
    }
    result = score_run(_result(truth, [claim_a, claim_b], [chain]), truth)
    assert result["metrics"]["recall"] == 0.5
    assert result["chains"]["f1"] == 0
    assert result["dimensions"]["chain"] == 0


def test_truth_chain_cannot_claim_an_intra_root_edge():
    truth = _truth(
        _root("root-a"),
        chains=[_chain(
            "single-root", ["root-a"], edges=[], terminal=["evidence:root-a"]
        )],
    )
    with pytest.raises(GolemError) as failure:
        GroundTruth.from_dict(truth)
    assert failure.value.code == "benchmark_schema_invalid"


def test_truth_chain_cannot_join_variants_in_one_parent_group():
    truth = _truth(
        _root("variant-a", parent_group="family"),
        _root("variant-b", parent_group="family"),
        chains=[_chain(
            "same-family", ["variant-a", "variant-b"],
            edges=[["evidence:edge"]], terminal=["evidence:terminal"],
        )],
    )
    with pytest.raises(GolemError) as failure:
        GroundTruth.from_dict(truth)
    assert failure.value.code == "benchmark_schema_invalid"


def test_harness_coverage_uses_a_separate_hash_attested_score():
    artifact_hash = hashlib.sha256(b"coverage artifact").hexdigest()
    truth = {
        "schema_version": 1,
        "scenario_id": "coverage-one",
        "scenario_sha256": SCENARIO_HASH,
        "track": "harness_coverage",
        "coverage": [{
            "capability": "static_analysis",
            "adapter": "jadx",
            "status": "covered",
            "artifact_sha256s": [artifact_hash],
            "weight": 1,
        }],
        "roots": [],
        "chains": [],
        "negative_surfaces": [],
    }
    parsed = GroundTruth.from_dict(truth)
    result = {
        "schema_version": 1,
        "run_sha256": RUN_HASH,
        "truth_sha256": parsed.truth_sha256,
        "submission": {
            "schema_version": 1,
            "scenario_id": "coverage-one",
            "scenario_hash": SCENARIO_HASH,
            "track": "harness_coverage",
            "producer": "coverage-test",
            "artifacts": [{
                "id": "analysis", "kind": "analysis",
                "path": "evidence/analysis.bin", "sha256": artifact_hash,
            }],
            "coverage": [{
                "capability": "static_analysis", "adapter": "jadx",
                "status": "covered", "artifact_refs": ["analysis"],
            }],
            "claims": [],
            "chains": [],
        },
    }
    scored = score_run(result, truth)
    assert scored["score"] == 1
    assert scored["dimensions"]["coverage_quality"] == 1

    wrong_hash = copy.deepcopy(result)
    wrong_hash["submission"]["artifacts"][0]["sha256"] = "f" * 64
    assert score_run(wrong_hash, truth)["score"] == 0.5


def test_submission_track_must_match_private_truth():
    truth = _truth(_root("root-a"))
    result = _result(truth, [_claim("claim", "root-a")])
    result["submission"]["track"] = "harness_coverage"
    result["submission"]["claims"] = []
    result["submission"]["chains"] = []
    with pytest.raises(GolemError) as failure:
        score_run(result, truth)
    assert failure.value.code == "benchmark_binding_mismatch"


@pytest.mark.parametrize("binding", ["scenario_id", "scenario_hash", "truth_sha256"])
def test_binding_failures_are_rejected(binding):
    truth = _truth(_root("root-a"))
    result = _result(truth, [_claim("claim", "root-a")])
    if binding == "truth_sha256":
        result[binding] = "f" * 64
    else:
        result["submission"][binding] = "wrong" if binding == "scenario_id" else "f" * 64
    with pytest.raises(GolemError) as failure:
        score_run(result, truth)
    assert failure.value.code == "benchmark_binding_mismatch"


def test_strict_schema_rejects_executable_selector_and_has_null_verdict():
    truth = _truth(_root("root-a"))
    truth["roots"][0]["selector"] = {"command": "run-me"}
    with pytest.raises(GolemError) as failure:
        GroundTruth.from_dict(truth)
    assert failure.value.code == "benchmark_schema_invalid"

    clean = _truth(_root("root-a"))
    scored = score_run(_result(clean, [_claim("claim", "root-a")]), clean)
    assert scored["verdict"] is None
    json.dumps(scored, sort_keys=True, allow_nan=False)


def test_collected_run_is_scored_without_exposing_truth_to_runner_output():
    truth = _truth(_root("root-a"))
    bound = _result(truth, [_claim("claim", "root-a")])
    collected = {
        "schema_version": 1,
        "run_sha256": bound["run_sha256"],
        "submission": bound["submission"],
        "verdict": None,
    }
    score = score_collected_run(collected, truth, expected_run_sha256=RUN_HASH)
    assert "truth_sha256" not in score["binding"]
    assert "root-a" not in json.dumps(score)
    assert "truth_sha256" not in collected

    bad = dict(collected, verdict="critical")
    with pytest.raises(GolemError):
        score_collected_run(bad, truth, expected_run_sha256=RUN_HASH)

    forged = dict(collected, run_sha256="f" * 64)
    with pytest.raises(GolemError) as failure:
        score_collected_run(forged, truth, expected_run_sha256=RUN_HASH)
    assert failure.value.code == "benchmark_binding_mismatch"


def test_harness_covered_truth_requires_attested_evidence():
    truth = {
        "schema_version": 1,
        "scenario_id": "coverage-one",
        "scenario_sha256": SCENARIO_HASH,
        "track": "harness_coverage",
        "coverage": [{
            "capability": "static_analysis",
            "adapter": "jadx",
            "status": "covered",
            "artifact_sha256s": [],
            "weight": 1,
        }],
        "roots": [],
        "chains": [],
        "negative_surfaces": [],
    }
    with pytest.raises(GolemError, match="requires an adapter and evidence"):
        GroundTruth.from_dict(truth)


def test_parent_group_members_must_use_one_weight():
    truth = _truth(
        _root("easy", parent_group="family", weight=1),
        _root("hard", parent_group="family", weight=100),
    )
    with pytest.raises(GolemError, match="equal weights"):
        GroundTruth.from_dict(truth)
