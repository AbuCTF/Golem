from __future__ import annotations

import pytest

from golem.errors import GolemError
from golem.evidence import EvidenceStore
from golem.experiments import ExperimentStore
from golem.research import ResearchGraph


def _stores(tmp_path):
    evidence = EvidenceStore("target", base_dir=tmp_path)
    experiments = ExperimentStore("target", base_dir=tmp_path)
    graph = ResearchGraph(
        "target",
        base_dir=tmp_path,
        evidence_store=evidence,
        experiment_store=experiments,
    )
    return evidence, experiments, graph


def test_research_graph_promotes_only_evidence_backed_primitives(tmp_path):
    evidence, experiments, graph = _stores(tmp_path)
    proof = evidence.capture_custom("before=false\nafter=true", description="postcondition")
    experiment = experiments.start("bridge reachability", "untrusted input reaches SQL")
    experiments.finish(experiment.id, "proven", "postcondition reproduced twice")
    hypothesis = graph.add_node("hypothesis", "Web content reaches native SQL")

    primitive = graph.validate_primitive(
        hypothesis.id,
        assertions={key: True for key in graph.REQUIRED_ASSERTIONS},
        evidence_ids=[proof.id],
        experiment_ids=[experiment.id],
    )

    assert primitive.status == "validated"
    assert graph.get(hypothesis.id).status == "validated"
    assert graph.edges()[0].relation == "derived_from"
    reloaded = ResearchGraph("target", base_dir=tmp_path)
    assert reloaded.get(primitive.id).attributes["assertions"]["reachable"] is True


def test_research_graph_refuses_missing_assertions_and_unproven_experiments(tmp_path):
    evidence, experiments, graph = _stores(tmp_path)
    proof = evidence.capture_custom("trace")
    experiment = experiments.start("candidate", "input reaches sink")
    hypothesis = graph.add_node("hypothesis", "candidate")

    with pytest.raises(GolemError) as incomplete:
        graph.validate_primitive(
            hypothesis.id,
            assertions={"reachable": True},
            evidence_ids=[proof.id],
            experiment_ids=[experiment.id],
        )
    assert incomplete.value.code == "research_assertions_incomplete"

    with pytest.raises(GolemError) as unproven:
        graph.validate_primitive(
            hypothesis.id,
            assertions={key: True for key in graph.REQUIRED_ASSERTIONS},
            evidence_ids=[proof.id],
            experiment_ids=[experiment.id],
        )
    assert unproven.value.code == "research_experiment_unproven"


def test_finding_requires_validated_parent_scope_and_impact_evidence(tmp_path):
    evidence, experiments, graph = _stores(tmp_path)
    proof = evidence.capture_custom("verified impact")
    experiment = experiments.start("impact", "unauthorized state changes")
    experiments.finish(experiment.id, "proven", "state changed")
    hypothesis = graph.add_node("hypothesis", "state change candidate")
    primitive = graph.validate_primitive(
        hypothesis.id,
        assertions={key: True for key in graph.REQUIRED_ASSERTIONS},
        evidence_ids=[proof.id],
        experiment_ids=[experiment.id],
    )

    with pytest.raises(GolemError) as scope_error:
        graph.create_finding(
            "Unauthorized state change",
            [primitive.id],
            impact="account state changed",
            scope="unknown",
            evidence_ids=[proof.id],
        )
    assert scope_error.value.code == "research_scope_unconfirmed"

    finding = graph.create_finding(
        "Unauthorized state change",
        [primitive.id],
        impact="account state changed",
        scope="in_scope",
        evidence_ids=[proof.id],
    )
    assert finding.status == "validated"
    assert graph.summary()["counts"]["finding"] == 1


def test_concurrent_graph_instances_do_not_overwrite_each_other(tmp_path):
    first = ResearchGraph("target", base_dir=tmp_path)
    second = ResearchGraph("target", base_dir=tmp_path)

    node_a = first.add_node("observation", "from worker a")
    node_b = second.add_node("observation", "from worker b")

    reloaded = ResearchGraph("target", base_dir=tmp_path)
    assert {item.id for item in reloaded.nodes()} == {node_a.id, node_b.id}


def test_research_snapshot_is_stable_and_changes_with_graph(tmp_path):
    graph = ResearchGraph("target", base_dir=tmp_path)
    graph.add_node("observation", "first")
    before = graph.export_snapshot()
    assert before == graph.export_snapshot()
    assert len(before["sha256"]) == 64

    graph.add_node("observation", "second")
    after = graph.export_snapshot()
    assert after["sha256"] != before["sha256"]
