from __future__ import annotations

from golem.evidence import EvidenceStore


def test_concurrent_evidence_stores_preserve_both_workers(tmp_path):
    first = EvidenceStore("target", base_dir=tmp_path)
    second = EvidenceStore("target", base_dir=tmp_path)

    evidence_a = first.capture_custom("worker a")
    evidence_b = second.capture_custom("worker b")

    reloaded = EvidenceStore("target", base_dir=tmp_path)
    assert {item.id for item in reloaded.list()} == {
        evidence_a.id,
        evidence_b.id,
    }
    assert reloaded.read(evidence_a.id) == "worker a"
    assert reloaded.read(evidence_b.id) == "worker b"
