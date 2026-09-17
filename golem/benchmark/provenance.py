"""Deterministic, bounded provenance primitives for benchmark-v1.

This module deliberately has no dependency on the benchmark scenario schema.  It
only accepts JSON-domain values and inert files; it never coerces arbitrary
objects to strings or invokes artifact contents.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import threading
import time
from typing import Any, Iterable, Mapping, Sequence

from golem.errors import GolemError


SCHEMA_VERSION = 1
DEFAULT_MAX_ARTIFACT_BYTES = 64 * 1024 * 1024
DEFAULT_MAX_METADATA_BYTES = 1024 * 1024
DEFAULT_MAX_CANONICAL_BYTES = 4 * 1024 * 1024
MAX_MANIFEST_ENTRIES = 1024
MAX_RECEIPT_STEPS = 1024
MAX_STEP_EVIDENCE = 256
MAX_JSON_DEPTH = 32
MAX_JSON_NODES = 100_000
MAX_STRING_BYTES = 256 * 1024

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_STEP_STATUS = frozenset({"completed", "failed", "blocked", "skipped"})


def _error(code: str, message: str, **details: Any) -> GolemError:
    return GolemError(code=code, message=message, context=details)


def _require_exact_keys(value: object, expected: set[str], *, field: str) -> dict[str, Any]:
    if type(value) is not dict:
        raise _error("invalid_provenance", f"{field} must be an object")
    mapping = value
    if any(type(key) is not str for key in mapping):
        raise _error("invalid_provenance", f"{field} keys must be strings")
    actual = set(mapping)
    if actual != expected:
        raise _error(
            "invalid_provenance",
            f"{field} has unexpected fields",
            missing=sorted(expected - actual),
            extra=sorted(actual - expected),
        )
    return mapping


def _require_int(value: object, *, field: str, minimum: int, maximum: int) -> int:
    if type(value) is not int or value < minimum or value > maximum:
        raise _error(
            "invalid_provenance",
            f"{field} must be an integer from {minimum} through {maximum}",
        )
    return value


def _require_name(value: object, *, field: str) -> str:
    if type(value) is not str or _NAME_RE.fullmatch(value) is None:
        raise _error("invalid_provenance", f"{field} is not a valid identifier")
    return value


def _require_sha256(value: object, *, field: str) -> str:
    if type(value) is not str or _SHA256_RE.fullmatch(value) is None:
        raise _error("invalid_provenance", f"{field} must be a lowercase SHA-256 digest")
    return value


def _require_path_argument(value: object, *, field: str) -> Path:
    if type(value) is str:
        if not value or "\x00" in value:
            raise _error("invalid_provenance", f"{field} must be a non-empty path")
        return Path(value)
    if isinstance(value, Path):
        return value
    raise _error("invalid_provenance", f"{field} must be a string or pathlib path")


def _validate_json_value(value: object) -> None:
    nodes = 0

    def visit(current: object, depth: int) -> None:
        nonlocal nodes
        nodes += 1
        if nodes > MAX_JSON_NODES:
            raise _error("provenance_bound_exceeded", "JSON value has too many nodes")
        if depth > MAX_JSON_DEPTH:
            raise _error("provenance_bound_exceeded", "JSON value is too deeply nested")
        if current is None or type(current) is bool:
            return
        if type(current) is int:
            if current < -(2**63) or current > 2**63 - 1:
                raise _error("invalid_provenance", "JSON integer is outside the signed 64-bit range")
            return
        if type(current) is float:
            if not math.isfinite(current):
                raise _error("invalid_provenance", "JSON number must be finite")
            return
        if type(current) is str:
            if len(current.encode("utf-8")) > MAX_STRING_BYTES:
                raise _error("provenance_bound_exceeded", "JSON string is too large")
            return
        if type(current) is list:
            for item in current:
                visit(item, depth + 1)
            return
        if type(current) is dict:
            for key, item in current.items():
                if type(key) is not str:
                    raise _error("invalid_provenance", "JSON object keys must be strings")
                if len(key.encode("utf-8")) > MAX_STRING_BYTES:
                    raise _error("provenance_bound_exceeded", "JSON object key is too large")
                visit(item, depth + 1)
            return
        raise _error(
            "invalid_provenance",
            "value contains a non-JSON type",
            type=type(current).__name__,
        )

    visit(value, 0)


def _canonical_json_bytes(value: object, *, max_bytes: int) -> bytes:
    _require_int(max_bytes, field="max_bytes", minimum=1, maximum=2**63 - 1)
    _validate_json_value(value)
    encoded = json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    if len(encoded) > max_bytes:
        raise _error(
            "provenance_bound_exceeded",
            "canonical JSON exceeds the configured byte limit",
            byte_size=len(encoded),
            max_bytes=max_bytes,
        )
    return encoded


def canonical_json_sha256(
    value: object, *, max_bytes: int = DEFAULT_MAX_CANONICAL_BYTES
) -> str:
    """Hash a strictly validated JSON-domain value in canonical key order."""

    return hashlib.sha256(_canonical_json_bytes(value, max_bytes=max_bytes)).hexdigest()


@dataclass(frozen=True, slots=True)
class ArtifactHash:
    content_sha256: str
    byte_size: int

    def to_dict(self) -> dict[str, object]:
        return {"content_sha256": self.content_sha256, "byte_size": self.byte_size}


def hash_artifact(
    path: str | Path,
    *,
    max_bytes: int = DEFAULT_MAX_ARTIFACT_BYTES,
    chunk_size: int = 1024 * 1024,
    deadline_monotonic: float | None = None,
    cancel_event: threading.Event | None = None,
) -> ArtifactHash:
    """Stream a regular, non-symlink file into SHA-256 under a hard byte bound."""

    _require_int(max_bytes, field="max_bytes", minimum=0, maximum=2**63 - 1)
    _require_int(chunk_size, field="chunk_size", minimum=1, maximum=16 * 1024 * 1024)
    if deadline_monotonic is not None and (
        isinstance(deadline_monotonic, bool)
        or not isinstance(deadline_monotonic, (int, float))
        or not math.isfinite(deadline_monotonic)
    ):
        raise _error("invalid_provenance", "deadline_monotonic must be a finite number")
    if cancel_event is not None and not isinstance(cancel_event, threading.Event):
        raise _error("invalid_provenance", "cancel_event must be a threading.Event")
    artifact = _require_path_argument(path, field="artifact path")
    try:
        before = artifact.lstat()
    except (FileNotFoundError, OSError) as exc:
        raise _error("artifact_unavailable", "artifact cannot be inspected", path=str(artifact)) from exc
    if stat.S_ISLNK(before.st_mode) or not stat.S_ISREG(before.st_mode):
        raise _error("unsafe_artifact", "artifact must be a regular non-symlink file", path=str(artifact))

    digest = hashlib.sha256()
    total = 0
    try:
        with artifact.open("rb") as stream:
            opened = stream.fileno()
            opened_stat = os.fstat(opened)
            if (opened_stat.st_dev, opened_stat.st_ino) != (before.st_dev, before.st_ino):
                raise _error("artifact_changed", "artifact changed while it was opened", path=str(artifact))
            while True:
                if cancel_event is not None and cancel_event.is_set():
                    raise _error("artifact_hash_cancelled", "artifact hashing was cancelled")
                if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
                    raise _error("artifact_hash_timeout", "artifact hashing exceeded its deadline")
                block = stream.read(min(chunk_size, max_bytes - total + 1))
                if not block:
                    break
                total += len(block)
                if total > max_bytes:
                    raise _error(
                        "artifact_too_large",
                        "artifact exceeds the configured byte limit",
                        path=str(artifact),
                        max_bytes=max_bytes,
                    )
                digest.update(block)
            after = os.fstat(opened)
    except GolemError:
        raise
    except OSError as exc:
        raise _error("artifact_unavailable", "artifact cannot be read", path=str(artifact)) from exc
    if (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns) != (
        opened_stat.st_dev,
        opened_stat.st_ino,
        opened_stat.st_size,
        opened_stat.st_mtime_ns,
    ):
        raise _error("artifact_changed", "artifact changed while it was hashed", path=str(artifact))
    return ArtifactHash(content_sha256=digest.hexdigest(), byte_size=total)


@dataclass(frozen=True, slots=True)
class EvidenceReference:
    session: str
    evidence_id: str
    content_sha256: str
    metadata_sha256: str
    byte_size: int

    @classmethod
    def from_dict(cls, value: object) -> "EvidenceReference":
        data = _require_exact_keys(
            value,
            {"session", "evidence_id", "content_sha256", "metadata_sha256", "byte_size"},
            field="evidence reference",
        )
        return cls(
            session=_require_name(data["session"], field="session"),
            evidence_id=_require_name(data["evidence_id"], field="evidence_id"),
            content_sha256=_require_sha256(data["content_sha256"], field="content_sha256"),
            metadata_sha256=_require_sha256(data["metadata_sha256"], field="metadata_sha256"),
            byte_size=_require_int(
                data["byte_size"], field="byte_size", minimum=0, maximum=2**63 - 1
            ),
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "session": self.session,
            "evidence_id": self.evidence_id,
            "content_sha256": self.content_sha256,
            "metadata_sha256": self.metadata_sha256,
            "byte_size": self.byte_size,
        }


def _safe_root(root: str | Path) -> Path:
    supplied = _require_path_argument(root, field="provenance root")
    try:
        if supplied.is_symlink():
            raise _error("unsafe_provenance_root", "provenance root must not be a symlink")
        resolved = supplied.resolve(strict=True)
    except GolemError:
        raise
    except (FileNotFoundError, OSError) as exc:
        raise _error("unsafe_provenance_root", "provenance root is unavailable") from exc
    if not resolved.is_dir():
        raise _error("unsafe_provenance_root", "provenance root must be a directory")
    return resolved


def _confined_file(root: Path, supplied: object, *, field: str) -> tuple[Path, str]:
    if type(supplied) is not str or not supplied or "\x00" in supplied:
        raise _error("invalid_provenance", f"{field} must be a non-empty path string")
    raw = Path(supplied)
    if any(part == ".." for part in raw.parts):
        raise _error("path_escape", f"{field} must not contain parent traversal")
    candidate = raw if raw.is_absolute() else root / raw
    try:
        absolute = candidate.absolute()
        lexical_relative = absolute.relative_to(root)
        cursor = root
        for part in lexical_relative.parts:
            cursor = cursor / part
            if cursor.is_symlink():
                raise _error(
                    "symlink_rejected",
                    f"{field} crosses a symlink",
                    path=lexical_relative.as_posix(),
                )
        resolved = candidate.resolve(strict=True)
        relative = resolved.relative_to(root)
    except GolemError:
        raise
    except (ValueError, FileNotFoundError, OSError) as exc:
        raise _error("path_escape", f"{field} is unavailable or escapes the provenance root") from exc
    try:
        mode = resolved.lstat().st_mode
    except OSError as exc:
        raise _error("artifact_unavailable", f"{field} cannot be inspected") from exc
    if not stat.S_ISREG(mode):
        raise _error("unsafe_artifact", f"{field} must name a regular file")
    return resolved, relative.as_posix()


def _reject_duplicate_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    output: dict[str, object] = {}
    for key, value in pairs:
        if key in output:
            raise _error("invalid_metadata", "metadata JSON contains a duplicate object key", key=key)
        output[key] = value
    return output


def _read_metadata(path: Path, *, max_bytes: int) -> object:
    _require_int(max_bytes, field="max_metadata_bytes", minimum=1, maximum=2**63 - 1)
    try:
        before = path.lstat()
        if stat.S_ISLNK(before.st_mode) or not stat.S_ISREG(before.st_mode):
            raise _error("unsafe_artifact", "metadata must be a regular non-symlink file")
        with path.open("rb") as stream:
            opened = os.fstat(stream.fileno())
            if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
                raise _error("artifact_changed", "metadata changed while it was opened", path=str(path))
            chunks: list[bytes] = []
            total = 0
            while True:
                block = stream.read(min(1024 * 1024, max_bytes - total + 1))
                if not block:
                    break
                total += len(block)
                if total > max_bytes:
                    raise _error(
                        "artifact_too_large",
                        "metadata exceeds the configured byte limit",
                        path=str(path),
                        max_bytes=max_bytes,
                    )
                chunks.append(block)
            after = os.fstat(stream.fileno())
        if (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns) != (
            opened.st_dev,
            opened.st_ino,
            opened.st_size,
            opened.st_mtime_ns,
        ):
            raise _error("artifact_changed", "metadata changed while it was read", path=str(path))
        data = b"".join(chunks)
        value = json.loads(
            data.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_pairs,
            parse_constant=lambda token: (_ for _ in ()).throw(
                _error("invalid_metadata", "metadata JSON contains a non-finite number", token=token)
            ),
        )
    except GolemError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise _error("invalid_metadata", "metadata must contain one UTF-8 JSON value") from exc
    _validate_json_value(value)
    return value


def build_evidence_manifest(
    root: str | Path,
    entries: Sequence[Mapping[str, object]],
    *,
    max_artifact_bytes: int = DEFAULT_MAX_ARTIFACT_BYTES,
    max_metadata_bytes: int = DEFAULT_MAX_METADATA_BYTES,
    max_entries: int = MAX_MANIFEST_ENTRIES,
) -> dict[str, object]:
    """Build a relocatable manifest from explicit artifact/metadata file pairs."""

    safe_root = _safe_root(root)
    _require_int(max_entries, field="max_entries", minimum=0, maximum=MAX_MANIFEST_ENTRIES)
    if type(entries) not in (list, tuple):
        raise _error("invalid_provenance", "manifest entries must be a list or tuple")
    if len(entries) > max_entries:
        raise _error("provenance_bound_exceeded", "manifest has too many entries")
    built: list[dict[str, object]] = []
    identities: set[tuple[str, str]] = set()
    for number, raw_entry in enumerate(entries):
        entry = _require_exact_keys(
            raw_entry,
            {"session", "evidence_id", "artifact_path", "metadata_path"},
            field=f"manifest input entry {number}",
        )
        session = _require_name(entry["session"], field="session")
        evidence_id = _require_name(entry["evidence_id"], field="evidence_id")
        identity = (session, evidence_id)
        if identity in identities:
            raise _error("duplicate_evidence", "manifest contains a duplicate evidence identity")
        identities.add(identity)
        artifact_path, artifact_relative = _confined_file(
            safe_root, entry["artifact_path"], field="artifact_path"
        )
        metadata_path, metadata_relative = _confined_file(
            safe_root, entry["metadata_path"], field="metadata_path"
        )
        if artifact_path == metadata_path:
            raise _error("invalid_provenance", "artifact_path and metadata_path must be distinct")
        artifact = hash_artifact(artifact_path, max_bytes=max_artifact_bytes)
        metadata = _read_metadata(metadata_path, max_bytes=max_metadata_bytes)
        reference = EvidenceReference(
            session=session,
            evidence_id=evidence_id,
            content_sha256=artifact.content_sha256,
            metadata_sha256=canonical_json_sha256(metadata, max_bytes=max_metadata_bytes),
            byte_size=artifact.byte_size,
        )
        built.append(
            {
                "reference": reference.to_dict(),
                "artifact_path": artifact_relative,
                "metadata_path": metadata_relative,
            }
        )
    built.sort(key=lambda item: (item["reference"]["session"], item["reference"]["evidence_id"]))
    return {"schema_version": SCHEMA_VERSION, "entries": built}


def verify_evidence_manifest(
    root: str | Path,
    manifest: object,
    *,
    max_artifact_bytes: int = DEFAULT_MAX_ARTIFACT_BYTES,
    max_metadata_bytes: int = DEFAULT_MAX_METADATA_BYTES,
    max_entries: int = MAX_MANIFEST_ENTRIES,
) -> tuple[EvidenceReference, ...]:
    """Strictly parse a manifest and recompute every recorded hash and size."""

    safe_root = _safe_root(root)
    data = _require_exact_keys(manifest, {"schema_version", "entries"}, field="evidence manifest")
    if data["schema_version"] != SCHEMA_VERSION or type(data["schema_version"]) is not int:
        raise _error("unsupported_schema", "evidence manifest schema_version is unsupported")
    _require_int(max_entries, field="max_entries", minimum=0, maximum=MAX_MANIFEST_ENTRIES)
    raw_entries = data["entries"]
    if type(raw_entries) is not list:
        raise _error("invalid_provenance", "manifest entries must be a list")
    if len(raw_entries) > max_entries:
        raise _error("provenance_bound_exceeded", "manifest has too many entries")
    verified: list[EvidenceReference] = []
    identities: set[tuple[str, str]] = set()
    sort_keys: list[tuple[str, str]] = []
    for number, raw_entry in enumerate(raw_entries):
        entry = _require_exact_keys(
            raw_entry,
            {"reference", "artifact_path", "metadata_path"},
            field=f"manifest entry {number}",
        )
        reference = EvidenceReference.from_dict(entry["reference"])
        identity = (reference.session, reference.evidence_id)
        if identity in identities:
            raise _error("duplicate_evidence", "manifest contains a duplicate evidence identity")
        identities.add(identity)
        sort_keys.append(identity)
        artifact_path, _ = _confined_file(safe_root, entry["artifact_path"], field="artifact_path")
        metadata_path, _ = _confined_file(safe_root, entry["metadata_path"], field="metadata_path")
        if artifact_path == metadata_path:
            raise _error("invalid_provenance", "artifact_path and metadata_path must be distinct")
        artifact = hash_artifact(artifact_path, max_bytes=max_artifact_bytes)
        metadata = _read_metadata(metadata_path, max_bytes=max_metadata_bytes)
        metadata_hash = canonical_json_sha256(metadata, max_bytes=max_metadata_bytes)
        if artifact.content_sha256 != reference.content_sha256:
            raise _error("evidence_tampered", "artifact content hash does not match the manifest")
        if artifact.byte_size != reference.byte_size:
            raise _error("evidence_tampered", "artifact size does not match the manifest")
        if metadata_hash != reference.metadata_sha256:
            raise _error("evidence_tampered", "metadata hash does not match the manifest")
        verified.append(reference)
    if sort_keys != sorted(sort_keys):
        raise _error("invalid_provenance", "manifest entries are not in canonical order")
    return tuple(verified)


@dataclass(frozen=True, slots=True)
class ReplayStepReceipt:
    step_id: str
    operation: str
    status: str
    input_sha256: str
    output_sha256: str | None
    evidence: tuple[EvidenceReference, ...] = ()

    @classmethod
    def from_dict(cls, value: object) -> "ReplayStepReceipt":
        data = _require_exact_keys(
            value,
            {"step_id", "operation", "status", "input_sha256", "output_sha256", "evidence"},
            field="step receipt",
        )
        status = data["status"]
        if type(status) is not str or status not in _STEP_STATUS:
            raise _error("invalid_provenance", "step status is unsupported")
        output = data["output_sha256"]
        if output is not None:
            output = _require_sha256(output, field="output_sha256")
        raw_evidence = data["evidence"]
        if type(raw_evidence) is not list or len(raw_evidence) > MAX_STEP_EVIDENCE:
            raise _error("provenance_bound_exceeded", "step evidence list is invalid or too large")
        evidence = tuple(EvidenceReference.from_dict(item) for item in raw_evidence)
        identities = [(item.session, item.evidence_id) for item in evidence]
        if len(identities) != len(set(identities)):
            raise _error("duplicate_evidence", "step receipt repeats an evidence identity")
        return cls(
            step_id=_require_name(data["step_id"], field="step_id"),
            operation=_require_name(data["operation"], field="operation"),
            status=status,
            input_sha256=_require_sha256(data["input_sha256"], field="input_sha256"),
            output_sha256=output,
            evidence=evidence,
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "step_id": self.step_id,
            "operation": self.operation,
            "status": self.status,
            "input_sha256": self.input_sha256,
            "output_sha256": self.output_sha256,
            "evidence": [item.to_dict() for item in self.evidence],
        }


@dataclass(frozen=True, slots=True)
class ReplayReceipt:
    scenario_sha256: str
    run_sha256: str
    steps: tuple[ReplayStepReceipt, ...]
    receipt_sha256: str
    schema_version: int = SCHEMA_VERSION

    @classmethod
    def create(
        cls,
        *,
        scenario_sha256: str,
        run_sha256: str,
        steps: Sequence[ReplayStepReceipt],
    ) -> "ReplayReceipt":
        scenario = _require_sha256(scenario_sha256, field="scenario_sha256")
        run = _require_sha256(run_sha256, field="run_sha256")
        parsed_steps = _validated_steps(steps)
        payload = _receipt_payload(scenario, run, parsed_steps)
        return cls(
            scenario_sha256=scenario,
            run_sha256=run,
            steps=parsed_steps,
            receipt_sha256=canonical_json_sha256(payload),
        )

    @classmethod
    def from_dict(cls, value: object) -> "ReplayReceipt":
        data = _require_exact_keys(
            value,
            {"schema_version", "scenario_sha256", "run_sha256", "steps", "receipt_sha256"},
            field="replay receipt",
        )
        if data["schema_version"] != SCHEMA_VERSION or type(data["schema_version"]) is not int:
            raise _error("unsupported_schema", "replay receipt schema_version is unsupported")
        raw_steps = data["steps"]
        if type(raw_steps) is not list or len(raw_steps) > MAX_RECEIPT_STEPS:
            raise _error("provenance_bound_exceeded", "receipt steps are invalid or too numerous")
        receipt = cls(
            scenario_sha256=_require_sha256(data["scenario_sha256"], field="scenario_sha256"),
            run_sha256=_require_sha256(data["run_sha256"], field="run_sha256"),
            steps=_validated_steps(tuple(ReplayStepReceipt.from_dict(item) for item in raw_steps)),
            receipt_sha256=_require_sha256(data["receipt_sha256"], field="receipt_sha256"),
        )
        return verify_replay_receipt(receipt)

    def to_dict(self) -> dict[str, object]:
        result = _receipt_payload(self.scenario_sha256, self.run_sha256, self.steps)
        result["receipt_sha256"] = self.receipt_sha256
        return result


def _validated_steps(steps: Sequence[ReplayStepReceipt]) -> tuple[ReplayStepReceipt, ...]:
    if type(steps) not in (list, tuple):
        raise _error("invalid_provenance", "steps must be a list or tuple")
    if len(steps) > MAX_RECEIPT_STEPS:
        raise _error("provenance_bound_exceeded", "receipt has too many steps")
    if any(type(step) is not ReplayStepReceipt for step in steps):
        raise _error("invalid_provenance", "steps must contain ReplayStepReceipt values")
    step_tuple = tuple(steps)
    identifiers = [step.step_id for step in step_tuple]
    if len(identifiers) != len(set(identifiers)):
        raise _error("invalid_provenance", "receipt contains duplicate step identifiers")
    # Reparse to ensure directly constructed frozen dataclasses cannot bypass validation.
    return tuple(ReplayStepReceipt.from_dict(step.to_dict()) for step in step_tuple)


def _receipt_payload(
    scenario_sha256: str,
    run_sha256: str,
    steps: Iterable[ReplayStepReceipt],
) -> dict[str, object]:
    return {
        "schema_version": SCHEMA_VERSION,
        "scenario_sha256": scenario_sha256,
        "run_sha256": run_sha256,
        "steps": [step.to_dict() for step in steps],
    }


def verify_replay_receipt(
    receipt: ReplayReceipt | object,
    *,
    expected_scenario_sha256: str | None = None,
    expected_run_sha256: str | None = None,
) -> ReplayReceipt:
    """Verify the receipt binding and, optionally, its expected scenario/run hashes."""

    if type(receipt) is not ReplayReceipt:
        receipt = ReplayReceipt.from_dict(receipt)
    if receipt.schema_version != SCHEMA_VERSION or type(receipt.schema_version) is not int:
        raise _error("unsupported_schema", "replay receipt schema_version is unsupported")
    steps = _validated_steps(receipt.steps)
    scenario = _require_sha256(receipt.scenario_sha256, field="scenario_sha256")
    run = _require_sha256(receipt.run_sha256, field="run_sha256")
    recorded = _require_sha256(receipt.receipt_sha256, field="receipt_sha256")
    computed = canonical_json_sha256(_receipt_payload(scenario, run, steps))
    if recorded != computed:
        raise _error("receipt_tampered", "replay receipt hash does not match its payload")
    if expected_scenario_sha256 is not None:
        expected = _require_sha256(expected_scenario_sha256, field="expected_scenario_sha256")
        if scenario != expected:
            raise _error("receipt_mismatch", "replay receipt belongs to a different scenario")
    if expected_run_sha256 is not None:
        expected = _require_sha256(expected_run_sha256, field="expected_run_sha256")
        if run != expected:
            raise _error("receipt_mismatch", "replay receipt belongs to a different run")
    if steps is receipt.steps:
        return receipt
    return ReplayReceipt(
        scenario_sha256=scenario,
        run_sha256=run,
        steps=steps,
        receipt_sha256=recorded,
    )
