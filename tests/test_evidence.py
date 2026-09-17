from __future__ import annotations

from pathlib import Path

import pytest

from golem.evidence import EvidenceStore
from golem.errors import GolemError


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


def test_evidence_is_sealed_with_full_content_and_metadata_hashes(tmp_path):
    store = EvidenceStore("target", base_dir=tmp_path)
    item = store.capture_custom("synthetic marker", source="fixture")

    verified = store.verify(item.id)

    assert len(item.content_sha256) == 64
    assert len(item.metadata_sha256) == 64
    assert verified["byte_size"] == len(b"synthetic marker")
    assert verified["verified"] is True


def test_evidence_verification_detects_content_tampering(tmp_path):
    store = EvidenceStore("target", base_dir=tmp_path)
    item = store.capture_custom("before")
    Path(item.data_path).write_text("after")

    with pytest.raises(GolemError) as failure:
        store.verify(item.id)
    assert failure.value.code == "evidence_integrity_failed"


def test_evidence_verification_rejects_symlink_replacement(tmp_path):
    store = EvidenceStore("target", base_dir=tmp_path)
    item = store.capture_custom("inside")
    outside = tmp_path / "outside.txt"
    outside.write_text("outside")
    path = Path(item.data_path)
    path.unlink()
    path.symlink_to(outside)

    with pytest.raises(GolemError) as failure:
        store.verify(item.id)
    assert failure.value.code == "evidence_integrity_failed"


def test_evidence_integrity_never_stringifies_non_json_metadata(tmp_path):
    store = EvidenceStore("target", base_dir=tmp_path)

    with pytest.raises(TypeError):
        store.capture_custom("value", unsupported=object())
