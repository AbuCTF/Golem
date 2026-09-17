from __future__ import annotations

from dataclasses import FrozenInstanceError
import hashlib
import json
from pathlib import Path
import threading
import time

import pytest

from golem.benchmark.provenance import (
    MAX_RECEIPT_STEPS,
    EvidenceReference,
    ReplayReceipt,
    ReplayStepReceipt,
    build_evidence_manifest,
    canonical_json_sha256,
    hash_artifact,
    verify_evidence_manifest,
    verify_replay_receipt,
)
from golem.errors import GolemError


ZERO_HASH = "0" * 64
ONE_HASH = "1" * 64
TWO_HASH = "2" * 64


def _write_pair(root: Path, name: str, content: bytes, metadata: object) -> dict[str, str]:
    artifact = root / f"{name}.bin"
    metadata_path = root / f"{name}.json"
    artifact.write_bytes(content)
    metadata_path.write_text(json.dumps(metadata), encoding="utf-8")
    return {
        "session": "session-1",
        "evidence_id": name,
        "artifact_path": artifact.name,
        "metadata_path": metadata_path.name,
    }


def _evidence() -> EvidenceReference:
    return EvidenceReference.from_dict(
        {
            "session": "session-1",
            "evidence_id": "ev-1",
            "content_sha256": ZERO_HASH,
            "metadata_sha256": ONE_HASH,
            "byte_size": 7,
        }
    )


def _step(step_id: str = "step-1") -> ReplayStepReceipt:
    return ReplayStepReceipt.from_dict(
        {
            "step_id": step_id,
            "operation": "observe",
            "status": "completed",
            "input_sha256": ZERO_HASH,
            "output_sha256": ONE_HASH,
            "evidence": [_evidence().to_dict()],
        }
    )


def test_canonical_json_hash_is_order_and_unicode_deterministic() -> None:
    first = {"z": [1, True, None], "é": "snowman ☃"}
    second = {"é": "snowman ☃", "z": [1, True, None]}
    expected = hashlib.sha256(
        '{"z":[1,true,null],"é":"snowman ☃"}'.encode("utf-8")
    ).hexdigest()
    assert canonical_json_sha256(first) == expected
    assert canonical_json_sha256(second) == expected


def test_canonical_json_rejects_coercion_nonfinite_and_bounds() -> None:
    class MustNotStringify:
        def __str__(self) -> str:
            raise AssertionError("object was stringified")

    with pytest.raises(GolemError):
        canonical_json_sha256({"unsafe": MustNotStringify()})
    with pytest.raises(GolemError):
        canonical_json_sha256({"number": float("nan")})
    with pytest.raises(GolemError):
        canonical_json_sha256({"large": "x" * 100}, max_bytes=16)


def test_hash_artifact_streams_and_enforces_bound(tmp_path: Path) -> None:
    artifact = tmp_path / "artifact.bin"
    artifact.write_bytes(b"abcdef")
    result = hash_artifact(artifact, max_bytes=6, chunk_size=2)
    assert result.content_sha256 == hashlib.sha256(b"abcdef").hexdigest()
    assert result.byte_size == 6
    with pytest.raises(GolemError):
        hash_artifact(artifact, max_bytes=5, chunk_size=2)

    class MustNotResolve:
        def __fspath__(self) -> str:
            raise AssertionError("object was treated as a path")

    with pytest.raises(GolemError):
        hash_artifact(MustNotResolve())  # type: ignore[arg-type]


def test_hash_artifact_honors_deadline_and_cancellation(tmp_path: Path) -> None:
    artifact = tmp_path / "artifact.bin"
    artifact.write_bytes(b"abcdef")
    with pytest.raises(GolemError) as expired:
        hash_artifact(artifact, deadline_monotonic=time.monotonic() - 1)
    assert expired.value.code == "artifact_hash_timeout"

    cancelled = threading.Event()
    cancelled.set()
    with pytest.raises(GolemError) as stopped:
        hash_artifact(artifact, cancel_event=cancelled)
    assert stopped.value.code == "artifact_hash_cancelled"


def test_evidence_reference_parser_is_strict_and_immutable() -> None:
    reference = _evidence()
    with pytest.raises(FrozenInstanceError):
        reference.byte_size = 3  # type: ignore[misc]
    invalid = reference.to_dict()
    invalid["extra"] = True
    with pytest.raises(GolemError):
        EvidenceReference.from_dict(invalid)
    invalid = reference.to_dict()
    invalid["byte_size"] = True
    with pytest.raises(GolemError):
        EvidenceReference.from_dict(invalid)
    invalid = reference.to_dict()
    invalid["content_sha256"] = ZERO_HASH.upper().replace("0", "A")
    with pytest.raises(GolemError):
        EvidenceReference.from_dict(invalid)


def test_manifest_build_is_deterministic_and_verifies(tmp_path: Path) -> None:
    second = _write_pair(tmp_path, "ev-2", b"second", {"b": 2, "a": 1})
    first = _write_pair(tmp_path, "ev-1", b"first", {"kind": "log"})
    manifest = build_evidence_manifest(tmp_path, [second, first])
    rebuilt = build_evidence_manifest(tmp_path, [first, second])
    assert manifest == rebuilt
    assert [entry["reference"]["evidence_id"] for entry in manifest["entries"]] == [
        "ev-1",
        "ev-2",
    ]
    assert len(verify_evidence_manifest(tmp_path, manifest)) == 2

    # Metadata hashes bind the parsed canonical JSON, not incidental formatting.
    (tmp_path / "ev-2.json").write_text('{\n  "a": 1, "b": 2\n}', encoding="utf-8")
    assert len(verify_evidence_manifest(tmp_path, manifest)) == 2


@pytest.mark.parametrize("target", ["ev-1.bin", "ev-1.json"])
def test_manifest_verification_detects_tampering(tmp_path: Path, target: str) -> None:
    entry = _write_pair(tmp_path, "ev-1", b"secret", {"kind": "log"})
    manifest = build_evidence_manifest(tmp_path, [entry])
    path = tmp_path / target
    if path.suffix == ".bin":
        path.write_bytes(b"tamper")
    else:
        path.write_text('{"kind":"other"}', encoding="utf-8")
    with pytest.raises(GolemError):
        verify_evidence_manifest(tmp_path, manifest)


def test_manifest_rejects_path_escape_and_symlinks(tmp_path: Path) -> None:
    outside = tmp_path.parent / f"{tmp_path.name}-outside.bin"
    outside.write_bytes(b"outside")
    metadata = tmp_path / "metadata.json"
    metadata.write_text("{}", encoding="utf-8")
    escaped = {
        "session": "session-1",
        "evidence_id": "ev-1",
        "artifact_path": f"../{outside.name}",
        "metadata_path": metadata.name,
    }
    with pytest.raises(GolemError):
        build_evidence_manifest(tmp_path, [escaped])

    real = tmp_path / "real.bin"
    real.write_bytes(b"inside")
    inside_link = tmp_path / "inside-link.bin"
    inside_link.symlink_to(real)
    escaped["artifact_path"] = inside_link.name
    with pytest.raises(GolemError):
        build_evidence_manifest(tmp_path, [escaped])

    link = tmp_path / "linked.bin"
    link.symlink_to(outside)
    escaped["artifact_path"] = link.name
    with pytest.raises(GolemError):
        build_evidence_manifest(tmp_path, [escaped])


def test_manifest_rejects_artifact_and_entry_bounds(tmp_path: Path) -> None:
    entry = _write_pair(tmp_path, "ev-1", b"1234", {})
    with pytest.raises(GolemError):
        build_evidence_manifest(tmp_path, [entry], max_artifact_bytes=3)
    with pytest.raises(GolemError):
        build_evidence_manifest(tmp_path, [entry], max_entries=0)


def test_replay_receipt_round_trip_is_deterministic_and_bound() -> None:
    first = ReplayReceipt.create(
        scenario_sha256=ZERO_HASH,
        run_sha256=TWO_HASH,
        steps=[_step()],
    )
    second = ReplayReceipt.create(
        scenario_sha256=ZERO_HASH,
        run_sha256=TWO_HASH,
        steps=[_step()],
    )
    assert first.to_dict() == second.to_dict()
    assert ReplayReceipt.from_dict(first.to_dict()) == first
    assert verify_replay_receipt(
        first, expected_scenario_sha256=ZERO_HASH, expected_run_sha256=TWO_HASH
    ) == first


def test_replay_receipt_detects_payload_and_expected_hash_tampering() -> None:
    receipt = ReplayReceipt.create(
        scenario_sha256=ZERO_HASH,
        run_sha256=TWO_HASH,
        steps=[_step()],
    ).to_dict()
    receipt["steps"][0]["status"] = "failed"
    with pytest.raises(GolemError):
        ReplayReceipt.from_dict(receipt)

    valid = ReplayReceipt.create(
        scenario_sha256=ZERO_HASH,
        run_sha256=TWO_HASH,
        steps=[_step()],
    )
    with pytest.raises(GolemError):
        verify_replay_receipt(valid, expected_run_sha256=ONE_HASH)
    with pytest.raises(GolemError):
        verify_replay_receipt(valid.to_dict(), expected_run_sha256=ONE_HASH)


def test_replay_receipt_strict_step_types_and_bounds() -> None:
    invalid = _step().to_dict()
    invalid["status"] = "success"
    with pytest.raises(GolemError):
        ReplayStepReceipt.from_dict(invalid)
    with pytest.raises(GolemError):
        ReplayReceipt.create(
            scenario_sha256=ZERO_HASH,
            run_sha256=ONE_HASH,
            steps=[_step("same"), _step("same")],
        )
    with pytest.raises(GolemError):
        ReplayReceipt.from_dict(
            {
                "schema_version": 1,
                "scenario_sha256": ZERO_HASH,
                "run_sha256": ONE_HASH,
                "steps": [_step(f"s-{number}").to_dict() for number in range(MAX_RECEIPT_STEPS + 1)],
                "receipt_sha256": TWO_HASH,
            }
        )
