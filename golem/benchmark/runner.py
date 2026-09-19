"""Digest-bound, device-free execution for offline benchmark scenarios.

Benchmark adapters are trusted, repository-owned Python objects.  The registry
is deliberately closed before a run starts and this module never imports an
adapter named by scenario data, starts a process, opens a socket, or exposes a
filesystem path to adapter code.
"""

from __future__ import annotations

import asyncio
from collections import deque
import hashlib
import inspect
import json
import os
import re
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Protocol, Sequence

from golem.benchmark.provenance import (
    EvidenceReference,
    ReplayReceipt,
    ReplayStepReceipt,
    build_evidence_manifest,
    canonical_json_sha256,
    hash_artifact,
    verify_evidence_manifest,
    verify_replay_receipt,
)
from golem.benchmark.schema import (
    ADAPTERS,
    CAPABILITIES,
    Artifact,
    BenchmarkScenario,
    BenchmarkSchemaError,
    BenchmarkSubmission,
    Capability,
    _portable_path_segment,
)
from golem.errors import GolemError
from golem.locking import file_lock


SCHEMA_VERSION = 1
MAX_RUN_BINDING_BYTES = 64 * 1024
MAX_FIXTURE_ARTIFACT_BYTES = 512 * 1024 * 1024
MAX_FIXTURE_TOTAL_BYTES = 1024 * 1024 * 1024
MAX_FIXTURE_PREFLIGHT_SECONDS = 60.0
MAX_FIXTURE_TAIL_BYTES = 16 * 1024 * 1024
MAX_OBSERVATION_FACTS = 256
MAX_FACT_BYTES = 4096
MAX_STEP_OUTPUT_ARTIFACTS = 32
MAX_OUTPUT_ARTIFACTS = 128
MAX_RUN_OBSERVATION_BYTES = 2 * 1024 * 1024
OUTPUT_ARTIFACT_KINDS = frozenset({"analysis", "evidence", "report", "log", "pcap", "tombstone"})
_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$")
_RUN_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


def _error(code: str, message: str, **context: Any) -> GolemError:
    return GolemError(code, message, context=context)


def _identifier(value: object, field: str) -> str:
    if type(value) is not str or _IDENTIFIER.fullmatch(value) is None:
        raise _error("benchmark_runner_invalid", f"{field} must be a bounded identifier")
    return value


def _run_identifier(value: object) -> str:
    if type(value) is not str or _RUN_IDENTIFIER.fullmatch(value) is None:
        raise _error("benchmark_runner_invalid", "run_id must be a portable bounded identifier")
    if not _portable_path_segment(value):
        raise _error("benchmark_runner_invalid", "run_id is not portable across supported hosts")
    return value


def _sha256(value: object, field: str) -> str:
    if type(value) is not str or _SHA256.fullmatch(value) is None:
        raise _error("benchmark_runner_invalid", f"{field} must be a lowercase SHA-256 digest")
    return value


def _exact_object(
    value: object,
    fields: set[str],
    field: str,
    *,
    code: str = "benchmark_runner_invalid",
) -> dict[str, Any]:
    if type(value) is not dict or any(type(key) is not str for key in value):
        raise _error(code, f"{field} must be an object")
    actual = set(value)
    if actual != fields:
        raise _error(
            code,
            f"{field} has unexpected fields",
            missing=sorted(fields - actual),
            extra=sorted(actual - fields),
        )
    return value


def _atomic_json(path: Path, value: object) -> None:
    encoded = json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ) + "\n"
    temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    try:
        temporary.write_text(encoded, encoding="utf-8")
        temporary.replace(path)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def _atomic_bytes(path: Path, value: bytes) -> None:
    temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    try:
        temporary.write_bytes(value)
        temporary.replace(path)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def _reject_duplicate_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise _error("benchmark_runner_invalid", "JSON contains a duplicate object key", key=key)
        result[key] = value
    return result


def _read_json(path: Path, *, max_bytes: int = 4 * 1024 * 1024) -> object:
    try:
        before = path.lstat()
        if path.is_symlink() or not path.is_file() or before.st_size > max_bytes:
            raise OSError("not a regular file")
        with path.open("rb") as stream:
            opened = os.fstat(stream.fileno())
            if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
                raise OSError("file changed while opening")
            data = stream.read(max_bytes + 1)
            after = os.fstat(stream.fileno())
        if len(data) > max_bytes:
            raise _error("benchmark_runner_invalid", f"{path.name} exceeds its byte limit")
        if (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns) != (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
        ):
            raise OSError("file changed while reading")
        return json.loads(data, object_pairs_hook=_reject_duplicate_pairs)
    except GolemError:
        raise
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise _error("benchmark_runner_invalid", f"cannot read {path.name}") from exc


@dataclass(frozen=True, slots=True)
class BenchmarkRunBinding:
    """An operator-supplied digest binding for one trusted-adapter run.

    This is not a signature and does not prove who created it. It prevents
    accidental scenario, bundle, and adapter drift between preparation and
    execution.
    """

    schema_version: int
    scenario_id: str
    scenario_sha256: str
    bundle_id: str
    bundle_sha256: str
    expires_at: int
    allowed_adapters: tuple[str, ...]
    acknowledge_trusted_adapter_execution: bool

    @classmethod
    def from_dict(cls, value: object) -> "BenchmarkRunBinding":
        fields = {
            "schema_version",
            "scenario_id",
            "scenario_sha256",
            "bundle_id",
            "bundle_sha256",
            "expires_at",
            "allowed_adapters",
            "acknowledge_trusted_adapter_execution",
        }
        data = _exact_object(value, fields, "benchmark run binding")
        if type(data["schema_version"]) is not int or data["schema_version"] != SCHEMA_VERSION:
            raise _error("benchmark_binding_invalid", "run binding schema_version must be 1")
        if type(data["expires_at"]) is not int or data["expires_at"] <= 0:
            raise _error("benchmark_binding_invalid", "expires_at must be a positive epoch second")
        adapters = data["allowed_adapters"]
        if type(adapters) is not list or len(adapters) > len(ADAPTERS):
            raise _error("benchmark_binding_invalid", "allowed_adapters must be a bounded array")
        parsed_adapters = tuple(_identifier(item, "allowed_adapters item") for item in adapters)
        if len(parsed_adapters) != len(set(parsed_adapters)) or tuple(sorted(parsed_adapters)) != parsed_adapters:
            raise _error(
                "benchmark_binding_invalid",
                "allowed_adapters must be unique and in canonical order",
            )
        if any(item not in ADAPTERS for item in parsed_adapters):
            raise _error("benchmark_binding_invalid", "run binding names an unsupported adapter")
        if data["acknowledge_trusted_adapter_execution"] is not True:
            raise _error(
                "benchmark_binding_invalid",
                "acknowledge_trusted_adapter_execution must be explicitly true",
            )
        result = cls(
            schema_version=SCHEMA_VERSION,
            scenario_id=_identifier(data["scenario_id"], "scenario_id"),
            scenario_sha256=_sha256(data["scenario_sha256"], "scenario_sha256"),
            bundle_id=_identifier(data["bundle_id"], "bundle_id"),
            bundle_sha256=_sha256(data["bundle_sha256"], "bundle_sha256"),
            expires_at=data["expires_at"],
            allowed_adapters=parsed_adapters,
            acknowledge_trusted_adapter_execution=True,
        )
        canonical_json_sha256(result.to_dict(), max_bytes=MAX_RUN_BINDING_BYTES)
        return result

    @classmethod
    def read(cls, path: str | Path) -> "BenchmarkRunBinding":
        supplied = Path(path)
        try:
            return cls.from_dict(_read_json(supplied, max_bytes=MAX_RUN_BINDING_BYTES))
        except GolemError as exc:
            if exc.code == "benchmark_binding_invalid":
                raise
            raise _error("benchmark_binding_invalid", "run binding cannot be read") from exc
        except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise _error("benchmark_binding_invalid", "run binding cannot be read") from exc

    @property
    def binding_sha256(self) -> str:
        return canonical_json_sha256(self.to_dict(), max_bytes=MAX_RUN_BINDING_BYTES)

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": self.schema_version,
            "scenario_id": self.scenario_id,
            "scenario_sha256": self.scenario_sha256,
            "bundle_id": self.bundle_id,
            "bundle_sha256": self.bundle_sha256,
            "expires_at": self.expires_at,
            "allowed_adapters": list(self.allowed_adapters),
            "acknowledge_trusted_adapter_execution": self.acknowledge_trusted_adapter_execution,
        }


@dataclass(frozen=True, slots=True)
class AdapterDescriptor:
    id: str
    capabilities: frozenset[str]
    execution_class: str = "trusted_offline"
    effects: frozenset[str] = frozenset({"fixture.read", "run.write"})

    def validated(self) -> "AdapterDescriptor":
        adapter_id = _identifier(self.id, "adapter id")
        if adapter_id not in ADAPTERS:
            raise _error("benchmark_adapter_rejected", "adapter ID is not in the closed schema allowlist")
        if type(self.capabilities) is not frozenset or not self.capabilities:
            raise _error("benchmark_adapter_rejected", "adapter capabilities must be a non-empty frozenset")
        if any(type(item) is not str or item not in CAPABILITIES for item in self.capabilities):
            raise _error("benchmark_adapter_rejected", "adapter declares an unsupported capability")
        if self.execution_class != "trusted_offline":
            raise _error("benchmark_adapter_rejected", "only trusted offline benchmark adapters are accepted")
        if self.effects != frozenset({"fixture.read", "run.write"}):
            raise _error("benchmark_adapter_rejected", "adapter effects exceed the declared offline boundary")
        return self


@dataclass(frozen=True, slots=True)
class AdapterFixture:
    id: str
    kind: str
    sha256: str

    @classmethod
    def from_artifact(cls, artifact: Artifact) -> "AdapterFixture":
        return cls(id=artifact.id, kind=artifact.kind, sha256=artifact.sha256)

    def to_dict(self) -> dict[str, str]:
        return {"id": self.id, "kind": self.kind, "sha256": self.sha256}


@dataclass(frozen=True, slots=True)
class AdapterRequest:
    scenario_id: str
    scenario_sha256: str
    capability: str
    adapter_id: str
    fixture_id: str
    fixture_package: str | None
    fixture_artifacts: tuple[AdapterFixture, ...]

    @property
    def fixture_artifact_ids(self) -> tuple[str, ...]:
        return tuple(item.id for item in self.fixture_artifacts)

    def to_dict(self) -> dict[str, object]:
        return {
            "scenario_id": self.scenario_id,
            "scenario_sha256": self.scenario_sha256,
            "capability": self.capability,
            "adapter_id": self.adapter_id,
            "fixture_id": self.fixture_id,
            "fixture_package": self.fixture_package,
            "fixture_artifacts": [item.to_dict() for item in self.fixture_artifacts],
        }


@dataclass(frozen=True, slots=True)
class AdapterObservation:
    status: str
    facts: tuple[str, ...]
    artifact_ids: tuple[str, ...]

    @classmethod
    def from_dict(cls, value: object) -> "AdapterObservation":
        data = _exact_object(
            value,
            {"status", "facts", "artifact_ids"},
            "adapter observation",
            code="benchmark_adapter_output_invalid",
        )
        if data["status"] not in {"covered", "attempted", "blocked"}:
            raise _error("benchmark_adapter_output_invalid", "adapter status is unsupported")
        facts = data["facts"]
        if type(facts) is not list or len(facts) > MAX_OBSERVATION_FACTS:
            raise _error("benchmark_adapter_output_invalid", "adapter facts are invalid or too numerous")
        parsed_facts = []
        for fact in facts:
            if type(fact) is not str or not fact or len(fact.encode("utf-8")) > MAX_FACT_BYTES or "\x00" in fact:
                raise _error("benchmark_adapter_output_invalid", "adapter fact is invalid or too large")
            parsed_facts.append(fact)
        artifact_ids = data["artifact_ids"]
        if type(artifact_ids) is not list or len(artifact_ids) > 128:
            raise _error("benchmark_adapter_output_invalid", "adapter artifact_ids are invalid")
        parsed_ids = tuple(_identifier(item, "artifact ID") for item in artifact_ids)
        if len(parsed_ids) != len(set(parsed_ids)):
            raise _error("benchmark_adapter_output_invalid", "adapter artifact_ids contain duplicates")
        if not parsed_ids:
            raise _error(
                "benchmark_adapter_output_invalid",
                "covered, attempted, or blocked adapter output requires evidence",
            )
        return cls(data["status"], tuple(parsed_facts), parsed_ids)

    def to_dict(self) -> dict[str, object]:
        return {"status": self.status, "facts": list(self.facts), "artifact_ids": list(self.artifact_ids)}


class BenchmarkAdapter(Protocol):
    async def run(self, request: AdapterRequest, context: "AdapterContext") -> Mapping[str, object]: ...


AdapterFactory = Callable[[], BenchmarkAdapter]


class AdapterRegistry:
    """Closed registry of trusted in-process adapters; scenario data cannot add code.

    Descriptor effects are admission metadata, not a Python sandbox. Only code
    already trusted by the embedding application belongs in this registry.
    """

    def __init__(self) -> None:
        self._entries: dict[str, tuple[AdapterDescriptor, AdapterFactory]] = {}
        self._frozen = False

    def register(self, descriptor: AdapterDescriptor, factory: AdapterFactory) -> None:
        if self._frozen:
            raise _error("benchmark_registry_frozen", "adapter registry is already frozen")
        descriptor.validated()
        if descriptor.id in self._entries:
            raise _error("benchmark_adapter_rejected", "adapter ID is already registered")
        if not callable(factory):
            raise _error("benchmark_adapter_rejected", "adapter factory must be callable")
        self._entries[descriptor.id] = (descriptor, factory)

    def freeze(self) -> None:
        self._frozen = True

    @property
    def frozen(self) -> bool:
        return self._frozen

    def resolve(self, capability: str, requested_adapter: str | None) -> tuple[AdapterDescriptor, AdapterFactory] | None:
        if not self._frozen:
            raise _error("benchmark_registry_open", "adapter registry must be frozen before planning")
        if requested_adapter is not None:
            entry = self._entries.get(requested_adapter)
            return entry if entry and capability in entry[0].capabilities else None
        matches = sorted(
            (entry for entry in self._entries.values() if capability in entry[0].capabilities),
            key=lambda entry: entry[0].id,
        )
        return matches[0] if matches else None


@dataclass(frozen=True, slots=True)
class _PlanStep:
    capability: Capability
    descriptor: AdapterDescriptor | None
    factory: AdapterFactory | None

    def public_dict(self) -> dict[str, object]:
        return {
            "capability": self.capability.name,
            "requested_adapter": self.capability.adapter,
            "resolved_adapter": self.descriptor.id if self.descriptor else None,
            "required": self.capability.required,
        }


@dataclass(frozen=True, slots=True)
class PreparedRun:
    run_id: str
    run_dir: Path
    bundle_root: Path
    scenario: BenchmarkScenario
    binding: BenchmarkRunBinding
    plan: tuple[_PlanStep, ...]


class _BudgetLedger:
    def __init__(self, scenario: BenchmarkScenario, *, expires_at: int) -> None:
        self.started = time.monotonic()
        self.wall_seconds = scenario.budgets.wall_seconds
        self.max_operations = scenario.budgets.max_operations
        self.max_evidence_bytes = scenario.budgets.max_evidence_bytes
        self.operations = 0
        self.evidence_bytes = 0
        self.artifacts = 0
        self.observation_bytes = 0
        self.expires_at = expires_at

    def remaining_seconds(self) -> float:
        expiry_remaining = self.expires_at - time.time()
        if expiry_remaining <= 0:
            raise _error("benchmark_binding_expired", "run binding expired during execution")
        remaining = min(
            self.wall_seconds - (time.monotonic() - self.started),
            expiry_remaining,
        )
        if remaining <= 0:
            raise _error("benchmark_budget_exceeded", "benchmark wall-clock budget is exhausted", budget="wall_seconds")
        return remaining

    def reserve_operation(self, count: int = 1) -> None:
        self.remaining_seconds()
        if type(count) is not int or count < 1 or self.operations + count > self.max_operations:
            raise _error("benchmark_budget_exceeded", "benchmark operation budget is exhausted", budget="max_operations")
        self.operations += count

    def reserve_evidence(self, byte_size: int) -> None:
        self.remaining_seconds()
        if type(byte_size) is not int or byte_size < 0 or self.evidence_bytes + byte_size > self.max_evidence_bytes:
            raise _error("benchmark_budget_exceeded", "benchmark evidence budget is exhausted", budget="max_evidence_bytes")
        self.evidence_bytes += byte_size

    def reserve_artifact(self) -> None:
        self.remaining_seconds()
        if self.artifacts >= MAX_OUTPUT_ARTIFACTS:
            raise _error(
                "benchmark_budget_exceeded",
                "benchmark artifact-count budget is exhausted",
                budget="max_output_artifacts",
            )
        self.artifacts += 1

    def reserve_observation(self, value: Mapping[str, object]) -> None:
        self.remaining_seconds()
        try:
            size = len(
                json.dumps(
                    value,
                    ensure_ascii=False,
                    allow_nan=False,
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8")
            )
        except (TypeError, ValueError, RecursionError) as exc:
            raise _error(
                "benchmark_adapter_output_invalid", "adapter observation must be bounded JSON"
            ) from exc
        if self.observation_bytes + size > MAX_RUN_OBSERVATION_BYTES:
            raise _error(
                "benchmark_budget_exceeded",
                "benchmark aggregate observation bound is exhausted",
                budget="max_observation_bytes",
            )
        self.observation_bytes += size

    def to_dict(self) -> dict[str, int]:
        return {"operations": self.operations, "evidence_bytes": self.evidence_bytes}


class AdapterContext:
    """Narrow capability object handed to a trusted benchmark adapter."""

    __slots__ = (
        "__artifacts",
        "__bundle_root",
        "__capability",
        "__closed",
        "__emitted",
        "__entries",
        "__ledger",
        "__provenance_session",
        "__run_dir",
    )

    def __init__(
        self,
        *,
        capability: str,
        bundle_root: Path,
        fixture_artifacts: Sequence[Artifact],
        run_dir: Path,
        ledger: _BudgetLedger,
        provenance_session: str,
    ) -> None:
        self.__capability = capability
        self.__bundle_root = bundle_root
        self.__run_dir = run_dir
        self.__ledger = ledger
        self.__provenance_session = provenance_session
        self.__artifacts = {item.id: item for item in fixture_artifacts}
        self.__emitted: list[Artifact] = []
        self.__entries: list[dict[str, str]] = []
        self.__closed = False

    def checkpoint(self, *, operations: int = 1) -> None:
        self.__ensure_open()
        self.__ledger.reserve_operation(operations)

    def read_fixture(self, artifact_id: str, *, max_bytes: int) -> bytes:
        self.__ensure_open()
        self.__ledger.reserve_operation()
        artifact = self.__artifacts.get(_identifier(artifact_id, "fixture artifact ID"))
        if artifact is None:
            raise _error("benchmark_fixture_invalid", "adapter requested an unknown fixture artifact")
        if type(max_bytes) is not int or not 1 <= max_bytes <= MAX_FIXTURE_ARTIFACT_BYTES:
            raise _error("benchmark_runner_invalid", "max_bytes is outside the fixture read bound")
        path = _confined_artifact(self.__bundle_root, artifact.path)
        try:
            before = path.lstat()
            with path.open("rb") as stream:
                opened = os.fstat(stream.fileno())
                if (before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino):
                    raise _error("benchmark_fixture_changed", "fixture changed while it was opened")
                value = stream.read(max_bytes + 1)
                after = os.fstat(stream.fileno())
        except GolemError:
            raise
        except OSError as exc:
            raise _error("benchmark_fixture_changed", "fixture became unavailable after preflight") from exc
        if len(value) > max_bytes:
            raise _error("benchmark_fixture_invalid", "fixture artifact exceeds the adapter read bound")
        if (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns) != (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
        ):
            raise _error("benchmark_fixture_changed", "fixture changed while it was read")
        if hashlib.sha256(value).hexdigest() != artifact.sha256:
            raise _error("benchmark_fixture_changed", "fixture artifact changed after preflight", artifact_id=artifact.id)
        return value

    async def read_fixture_tail(
        self, artifact_id: str, *, max_bytes: int
    ) -> tuple[int, bytes]:
        """Hash one pinned fixture while retaining the same stream's bounded tail."""
        self.__ensure_open()
        self.__ledger.reserve_operation()
        artifact = self.__artifacts.get(_identifier(artifact_id, "fixture artifact ID"))
        if artifact is None:
            raise _error("benchmark_fixture_invalid", "adapter requested an unknown fixture artifact")
        if type(max_bytes) is not int or not 1 <= max_bytes <= MAX_FIXTURE_TAIL_BYTES:
            raise _error("benchmark_runner_invalid", "fixture tail bound is invalid")
        path = _confined_artifact(self.__bundle_root, artifact.path)
        cancelled = threading.Event()
        try:
            return await asyncio.to_thread(
                self.__read_fixture_tail_sync,
                path,
                artifact,
                max_bytes,
                cancelled,
            )
        finally:
            cancelled.set()

    def __read_fixture_tail_sync(
        self,
        path: Path,
        artifact: Artifact,
        max_bytes: int,
        cancelled: threading.Event,
    ) -> tuple[int, bytes]:
        try:
            before = path.lstat()
            digest = hashlib.sha256()
            chunks: deque[bytes] = deque()
            retained = 0
            total_size = 0
            with path.open("rb") as stream:
                opened = os.fstat(stream.fileno())
                if (before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino):
                    raise _error("benchmark_fixture_changed", "fixture changed while it was opened")
                while True:
                    if cancelled.is_set():
                        raise _error(
                            "benchmark_budget_exceeded",
                            "fixture tail read was cancelled",
                            budget="wall_seconds",
                        )
                    self.__ledger.remaining_seconds()
                    block = stream.read(1024 * 1024)
                    if not block:
                        break
                    digest.update(block)
                    chunks.append(block)
                    retained += len(block)
                    total_size += len(block)
                    while retained > max_bytes:
                        excess = retained - max_bytes
                        first = chunks[0]
                        if excess >= len(first):
                            retained -= len(chunks.popleft())
                        else:
                            chunks[0] = first[excess:]
                            retained -= excess
                after = os.fstat(stream.fileno())
        except GolemError:
            raise
        except OSError as exc:
            raise _error("benchmark_fixture_changed", "fixture became unavailable after preflight") from exc
        if (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns) != (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
        ):
            raise _error("benchmark_fixture_changed", "fixture changed while it was read")
        if digest.hexdigest() != artifact.sha256:
            raise _error(
                "benchmark_fixture_changed",
                "fixture artifact changed after preflight",
                artifact_id=artifact.id,
            )
        if total_size != opened.st_size:
            raise _error("benchmark_fixture_changed", "fixture size changed while it was read")
        return total_size, b"".join(chunks)

    def emit_artifact(self, kind: str, content: bytes, metadata: Mapping[str, object]) -> str:
        self.__ensure_open()
        self.__ledger.reserve_operation()
        if kind not in OUTPUT_ARTIFACT_KINDS:
            raise _error("benchmark_adapter_output_invalid", "adapter emitted an unsupported artifact kind")
        if type(content) is not bytes:
            raise _error("benchmark_adapter_output_invalid", "artifact content must be bytes")
        metadata_dict = dict(metadata) if type(metadata) is dict else None
        if metadata_dict is None:
            raise _error("benchmark_adapter_output_invalid", "artifact metadata must be a plain object")
        try:
            metadata_bytes = json.dumps(
                metadata_dict,
                ensure_ascii=False,
                allow_nan=False,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        except (TypeError, ValueError, RecursionError) as exc:
            raise _error(
                "benchmark_adapter_output_invalid", "artifact metadata must be bounded JSON"
            ) from exc
        if len(metadata_bytes) > 1024 * 1024:
            raise _error("benchmark_adapter_output_invalid", "artifact metadata exceeds 1 MiB")
        if len(self.__emitted) >= MAX_STEP_OUTPUT_ARTIFACTS:
            raise _error(
                "benchmark_budget_exceeded",
                "benchmark per-capability artifact bound is exhausted",
                budget="max_step_output_artifacts",
            )
        self.__ledger.reserve_evidence(len(content) + len(metadata_bytes) + 1)
        self.__ledger.reserve_artifact()
        evidence_id = f"{self.__capability}-{len(self.__emitted) + 1:04d}"
        directory = self.__run_dir / "evidence"
        try:
            if self.__run_dir.is_symlink() or self.__run_dir.resolve(strict=True) != self.__run_dir:
                raise OSError("unsafe run directory")
            directory.mkdir(mode=0o700, exist_ok=True)
            if directory.is_symlink() or directory.resolve(strict=True).parent != self.__run_dir:
                raise OSError("unsafe evidence directory")
        except OSError as exc:
            raise _error("benchmark_path_unsafe", "benchmark evidence directory is unsafe") from exc
        artifact_path = directory / f"{evidence_id}.bin"
        metadata_path = directory / f"{evidence_id}.metadata.json"
        if artifact_path.exists() or metadata_path.exists():
            raise _error("benchmark_runner_invalid", "deterministic artifact path already exists")
        try:
            _atomic_bytes(artifact_path, content)
            _atomic_json(metadata_path, metadata_dict)
            content_hash = hash_artifact(artifact_path, max_bytes=len(content)).content_sha256
        except Exception:
            for created in (artifact_path, metadata_path):
                try:
                    created.unlink()
                except FileNotFoundError:
                    pass
            raise
        artifact = Artifact(
            id=evidence_id,
            kind=kind,
            path=artifact_path.relative_to(self.__run_dir).as_posix(),
            sha256=content_hash,
        )
        self.__emitted.append(artifact)
        self.__entries.append(
            {
                "session": self.__provenance_session,
                "evidence_id": evidence_id,
                "artifact_path": artifact.path,
                "metadata_path": metadata_path.relative_to(self.__run_dir).as_posix(),
            }
        )
        return evidence_id

    @property
    def emitted_artifacts(self) -> tuple[Artifact, ...]:
        return tuple(self.__emitted)

    @property
    def manifest_entries(self) -> tuple[dict[str, str], ...]:
        return tuple(self.__entries)

    def close(self) -> None:
        self.__closed = True

    def __ensure_open(self) -> None:
        if self.__closed:
            raise _error("benchmark_context_closed", "benchmark adapter context is closed")


def fixture_bundle_sha256(scenario: BenchmarkScenario) -> str:
    fixture = scenario.fixture
    payload = {
        "id": fixture.id,
        "bundle_id": fixture.bundle_id,
        "package": fixture.package,
        "artifacts": [item.to_dict() for item in fixture.artifacts],
    }
    return canonical_json_sha256(payload)


def _safe_directory(path: Path, *, create: bool = False) -> Path:
    try:
        if create:
            path.mkdir(parents=True, exist_ok=True)
        if path.is_symlink():
            raise OSError("symlink")
        resolved = path.resolve(strict=True)
        if not resolved.is_dir():
            raise OSError("not a directory")
        return resolved
    except OSError as exc:
        raise _error("benchmark_path_unsafe", "benchmark directory is unavailable or unsafe") from exc


def _confined_artifact(root: Path, relative: str) -> Path:
    candidate = root
    try:
        for part in relative.split("/"):
            candidate = candidate / part
            if candidate.is_symlink():
                raise OSError("symlink")
        resolved = candidate.resolve(strict=True)
        resolved.relative_to(root)
        if not resolved.is_file() or resolved.is_symlink():
            raise OSError("not a regular file")
        return resolved
    except (OSError, ValueError) as exc:
        raise _error("benchmark_fixture_invalid", "fixture path is missing, linked, or outside its bundle") from exc


class BenchmarkRunner:
    """Prepare, execute, verify, and collect a trusted offline benchmark run."""

    def __init__(
        self, root: str | Path, registry: AdapterRegistry, *, create_root: bool = True
    ) -> None:
        self.root = _safe_directory(Path(root), create=create_root)
        if not registry.frozen:
            registry.freeze()
        self.registry = registry
        self._execution_locks: dict[str, asyncio.Lock] = {}

    def prepare(
        self,
        scenario: BenchmarkScenario | Mapping[str, Any],
        *,
        bundle_root: str | Path,
        binding: BenchmarkRunBinding | Mapping[str, Any],
        run_id: str | None = None,
    ) -> PreparedRun:
        try:
            parsed = scenario if isinstance(scenario, BenchmarkScenario) else BenchmarkScenario.from_dict(scenario)
        except BenchmarkSchemaError as exc:
            raise _error("benchmark_scenario_invalid", "scenario failed schema validation") from exc
        run_binding = binding if isinstance(binding, BenchmarkRunBinding) else BenchmarkRunBinding.from_dict(binding)
        self._check_binding(parsed, run_binding)
        bundle = _safe_directory(Path(bundle_root))
        preflight_seconds = min(
            float(parsed.budgets.wall_seconds),
            max(0.0, run_binding.expires_at - time.time()),
            MAX_FIXTURE_PREFLIGHT_SECONDS,
        )
        try:
            self._verify_fixture(
                parsed,
                bundle,
                deadline_monotonic=time.monotonic() + preflight_seconds,
            )
        except GolemError as exc:
            if exc.code == "benchmark_budget_exceeded" and time.time() >= run_binding.expires_at:
                raise _error(
                    "benchmark_binding_expired",
                    "run binding expired during fixture preflight",
                ) from None
            raise
        self._check_binding(parsed, run_binding)
        plan = self._plan(parsed, run_binding)
        identifier = _run_identifier(run_id or f"run-{uuid.uuid4().hex[:16]}")
        run_dir = self.root / identifier
        try:
            run_dir.mkdir(mode=0o700)
        except FileExistsError as exc:
            raise _error("benchmark_run_exists", "benchmark run ID already exists", run_id=identifier) from exc
        _atomic_json(run_dir / "scenario.json", parsed.to_dict())
        _atomic_json(run_dir / "run-binding.json", run_binding.to_dict())
        _atomic_json(run_dir / "plan.json", [step.public_dict() for step in plan])
        _atomic_json(
            run_dir / "state.json",
            {"schema_version": 1, "run_id": identifier, "status": "created", "terminal": False},
        )
        _atomic_json(run_dir / "events.json", [])
        return PreparedRun(identifier, run_dir, bundle, parsed, run_binding, plan)

    async def execute(self, prepared: PreparedRun) -> dict[str, object]:
        self._assert_prepared_identity(prepared)
        task_lock = self._execution_locks.setdefault(prepared.run_id, asyncio.Lock())
        async with task_lock:
            prepared = self._reload_prepared(prepared)
            with file_lock(prepared.run_dir / "execution.lock", timeout=0.1):
                return await self._execute_once(prepared)

    async def _execute_once(self, prepared: PreparedRun) -> dict[str, object]:
        self._transition(prepared, "preflight", expected={"created"})
        ledger = _BudgetLedger(prepared.scenario, expires_at=prepared.binding.expires_at)
        coverage: list[dict[str, object]] = []
        observations: list[dict[str, object]] = []
        artifacts: list[Artifact] = []
        manifest_entries: list[dict[str, str]] = []
        receipts: list[ReplayStepReceipt] = []
        active: tuple[int, _PlanStep, AdapterRequest, AdapterContext] | None = None
        try:
            self._check_binding(prepared.scenario, prepared.binding)
            remaining = ledger.remaining_seconds()
            fixture_cancelled = threading.Event()
            try:
                await asyncio.wait_for(
                    asyncio.to_thread(
                        self._verify_fixture,
                        prepared.scenario,
                        prepared.bundle_root,
                        deadline_monotonic=time.monotonic() + remaining,
                        cancel_event=fixture_cancelled,
                    ),
                    timeout=remaining,
                )
            except asyncio.TimeoutError as exc:
                if time.time() >= prepared.binding.expires_at:
                    raise _error(
                        "benchmark_binding_expired",
                        "run binding expired during fixture verification",
                    ) from exc
                raise _error(
                    "benchmark_budget_exceeded",
                    "fixture verification exhausted the wall-clock budget",
                    budget="wall_seconds",
                ) from exc
            except GolemError as exc:
                if exc.code == "benchmark_budget_exceeded" and time.time() >= prepared.binding.expires_at:
                    raise _error(
                        "benchmark_binding_expired",
                        "run binding expired during fixture verification",
                    ) from None
                raise
            finally:
                fixture_cancelled.set()
            ledger.remaining_seconds()
            self._transition(prepared, "running", expected={"preflight"})
            for index, step in enumerate(prepared.plan):
                ledger.remaining_seconds()
                self._check_binding(prepared.scenario, prepared.binding)
                if step.descriptor is None or step.factory is None:
                    coverage.append(
                        {
                            "capability": step.capability.name,
                            "adapter": None,
                            "status": "unavailable",
                            "artifact_refs": [],
                        }
                    )
                    observations.append(
                        {
                            "capability": step.capability.name,
                            "adapter": None,
                            "status": "unavailable",
                            "facts": [],
                            "artifact_ids": [],
                        }
                    )
                    ledger.reserve_observation(observations[-1])
                    receipts.append(
                        ReplayStepReceipt.from_dict(
                            {
                                "step_id": f"step-{index + 1:04d}",
                                "operation": step.capability.name,
                                "status": "skipped",
                                "input_sha256": canonical_json_sha256(step.public_dict()),
                                "output_sha256": None,
                                "evidence": [],
                            }
                        )
                    )
                    continue
                ledger.reserve_operation()
                request = AdapterRequest(
                    scenario_id=prepared.scenario.id,
                    scenario_sha256=prepared.scenario.scenario_hash,
                    capability=step.capability.name,
                    adapter_id=step.descriptor.id,
                    fixture_id=prepared.scenario.fixture.id,
                    fixture_package=prepared.scenario.fixture.package,
                    fixture_artifacts=tuple(
                        AdapterFixture.from_artifact(item)
                        for item in prepared.scenario.fixture.artifacts
                    ),
                )
                context = AdapterContext(
                    capability=step.capability.name,
                    bundle_root=prepared.bundle_root,
                    fixture_artifacts=prepared.scenario.fixture.artifacts,
                    run_dir=prepared.run_dir,
                    ledger=ledger,
                    provenance_session=f"scenario-{prepared.scenario.scenario_hash[:16]}",
                )
                active = (index, step, request, context)
                try:
                    adapter = step.factory()
                    if not inspect.iscoroutinefunction(adapter.run):
                        raise TypeError("adapter run must be declared with async def")
                    operation = adapter.run(request, context)
                    if not inspect.isawaitable(operation):
                        raise TypeError("adapter run did not return an awaitable")
                    raw = await asyncio.wait_for(operation, timeout=ledger.remaining_seconds())
                except asyncio.CancelledError:
                    raise
                except asyncio.TimeoutError as exc:
                    if time.time() >= prepared.binding.expires_at:
                        raise _error(
                            "benchmark_binding_expired",
                            "run binding expired during adapter execution",
                        ) from exc
                    raise _error(
                        "benchmark_budget_exceeded",
                        "benchmark wall-clock budget is exhausted",
                        budget="wall_seconds",
                    ) from exc
                except GolemError as exc:
                    if exc.code == "benchmark_budget_exceeded":
                        raise _error(
                            "benchmark_budget_exceeded",
                            "benchmark adapter exhausted a configured budget",
                            budget=exc.context.get("budget", "adapter_context"),
                        ) from None
                    if exc.code == "benchmark_binding_expired":
                        raise
                    if exc.code in {"benchmark_fixture_changed", "benchmark_fixture_invalid"}:
                        raise _error(exc.code, "benchmark fixture failed validation during adapter execution") from None
                    raise _error(
                        "benchmark_adapter_failed",
                        "benchmark adapter failed",
                        adapter_id=step.descriptor.id,
                        exception_type="adapter_exception",
                    ) from None
                except Exception as exc:
                    raise _error(
                        "benchmark_adapter_failed",
                        "benchmark adapter failed",
                        adapter_id=step.descriptor.id,
                        exception_type="adapter_exception",
                    ) from None
                finally:
                    context.close()
                observation = AdapterObservation.from_dict(raw)
                ledger.reserve_observation(observation.to_dict())
                emitted = context.emitted_artifacts
                emitted_ids = tuple(item.id for item in emitted)
                if observation.artifact_ids != emitted_ids:
                    raise _error(
                        "benchmark_adapter_output_invalid",
                        "adapter observation must reference every emitted artifact in emission order",
                    )
                artifacts.extend(emitted)
                manifest_entries.extend(context.manifest_entries)
                coverage.append(
                    {
                        "capability": step.capability.name,
                        "adapter": step.descriptor.id,
                        "status": observation.status,
                        "artifact_refs": list(observation.artifact_ids),
                    }
                )
                observations.append(
                    {
                        "capability": step.capability.name,
                        "adapter": step.descriptor.id,
                        **observation.to_dict(),
                    }
                )
                evidence = self._references_for(prepared.run_dir, context.manifest_entries)
                receipts.append(
                    ReplayStepReceipt.from_dict(
                        {
                            "step_id": f"step-{index + 1:04d}",
                            "operation": step.capability.name,
                            "status": "blocked" if observation.status == "blocked" else "completed",
                            "input_sha256": canonical_json_sha256(request.to_dict()),
                            "output_sha256": canonical_json_sha256(observation.to_dict()),
                            "evidence": [item.to_dict() for item in evidence],
                        }
                    )
                )
                active = None
                self._event(prepared, "adapter_completed", step=step.public_dict(), status=observation.status)
            return await self._finalize_terminal(
                prepared, "completed", ledger, coverage, observations,
                artifacts, manifest_entries, receipts
            )
        except asyncio.CancelledError:
            if active is not None:
                self._capture_partial(
                    *active, prepared.run_dir, coverage, observations, artifacts,
                    manifest_entries, receipts
                )
            await self._await_finalization(
                self._finalize_terminal(
                    prepared, "cancelled", ledger, coverage, observations,
                    artifacts, manifest_entries, receipts
                )
            )
            raise
        except GolemError as exc:
            if active is not None:
                self._capture_partial(
                    *active, prepared.run_dir, coverage, observations, artifacts,
                    manifest_entries, receipts
                )
            status = "budget_exceeded" if exc.code == "benchmark_budget_exceeded" else "failed"
            await self._await_finalization(
                self._finalize_terminal(
                    prepared, status, ledger, coverage, observations,
                    artifacts, manifest_entries, receipts,
                    error_code=exc.code,
                )
            )
            raise
    def status(self, run_id: str) -> dict[str, object]:
        state = _exact_object(
            _read_json(self._run_dir(run_id) / "state.json"),
            {"schema_version", "run_id", "status", "terminal"},
            "run state",
        )
        nonterminal = {"created", "preflight", "running", "finalizing"}
        terminal = {"completed", "failed", "budget_exceeded", "cancelled", "interrupted"}
        if (
            state["schema_version"] != 1
            or state["run_id"] != run_id
            or state["status"] not in nonterminal | terminal
            or type(state["terminal"]) is not bool
            or state["terminal"] is (state["status"] in nonterminal)
        ):
            raise _error("benchmark_runner_invalid", "benchmark run state is invalid")
        return state

    def summary(self, run_id: str) -> dict[str, object]:
        return self.verify(run_id)

    def verify(self, run_id: str) -> dict[str, object]:
        """Recompute every terminal run binding and reject altered output."""
        run_dir = self._run_dir(run_id)
        state = self.status(run_id)
        if state["terminal"] is not True:
            raise _error("benchmark_run_incomplete", "benchmark run is not terminal")
        if not (run_dir / "summary.json").is_file():
            raise _error("benchmark_run_incomplete", "benchmark run has no terminal summary")
        raw_scenario = _read_json(run_dir / "scenario.json")
        try:
            scenario = BenchmarkScenario.from_dict(raw_scenario)
        except BenchmarkSchemaError as exc:
            raise _error("benchmark_run_tampered", "persisted scenario is invalid") from exc
        binding = BenchmarkRunBinding.from_dict(_read_json(run_dir / "run-binding.json"))
        if (
            binding.scenario_id != scenario.id
            or binding.scenario_sha256 != scenario.scenario_hash
            or binding.bundle_id != scenario.fixture.bundle_id
            or binding.bundle_sha256 != scenario.fixture.bundle_sha256
        ):
            raise _error("benchmark_run_tampered", "persisted run binding does not match its scenario")
        raw_summary = _read_json(run_dir / "summary.json")
        fields = {
            "schema_version", "scenario_id", "scenario_sha256", "track",
            "bundle_id", "bundle_sha256",
            "run_binding_sha256", "status", "coverage", "observations", "artifacts",
            "budget_usage", "error_code", "evidence_manifest_sha256", "run_id", "run_sha256",
            "receipt_sha256", "replay_steps_sha256", "plan_sha256", "events_sha256",
            "verdict",
        }
        summary = _exact_object(raw_summary, fields, "benchmark summary")
        if (
            summary["schema_version"] != 1
            or summary["run_id"] != run_id
            or summary["status"] != state["status"]
            or summary["verdict"] is not None
            or summary["scenario_id"] != scenario.id
            or summary["scenario_sha256"] != scenario.scenario_hash
            or summary["track"] != scenario.track
            or summary["bundle_id"] != scenario.fixture.bundle_id
            or summary["bundle_sha256"] != scenario.fixture.bundle_sha256
            or summary["run_binding_sha256"] != binding.binding_sha256
        ):
            raise _error("benchmark_run_tampered", "terminal summary bindings do not match")
        deterministic = {
            key: summary[key]
            for key in (
                "schema_version", "scenario_id", "scenario_sha256", "track", "bundle_id",
                "bundle_sha256", "run_binding_sha256", "status", "coverage",
                "observations", "artifacts", "budget_usage", "error_code",
                "evidence_manifest_sha256", "replay_steps_sha256", "plan_sha256",
                "events_sha256",
            )
        }
        if canonical_json_sha256(deterministic) != summary["run_sha256"]:
            raise _error("benchmark_run_tampered", "run digest does not match the terminal summary")
        manifest = _read_json(run_dir / "evidence-manifest.json")
        references = verify_evidence_manifest(run_dir, manifest)
        if canonical_json_sha256(manifest) != summary["evidence_manifest_sha256"]:
            raise _error("benchmark_run_tampered", "evidence manifest digest does not match")
        if canonical_json_sha256(_read_json(run_dir / "plan.json")) != summary["plan_sha256"]:
            raise _error("benchmark_run_tampered", "run plan digest does not match")
        if canonical_json_sha256(_read_json(run_dir / "events.json")) != summary["events_sha256"]:
            raise _error("benchmark_run_tampered", "event journal digest does not match")
        entries = manifest.get("entries") if type(manifest) is dict else None
        if type(entries) is not list:
            raise _error("benchmark_run_tampered", "evidence manifest entries are invalid")
        artifacts = summary["artifacts"]
        if type(artifacts) is not list or len(artifacts) != len(references):
            raise _error("benchmark_run_tampered", "summary artifacts do not match evidence")
        by_id = {item.evidence_id: (item, entry) for item, entry in zip(references, entries)}
        expected_evidence_paths = {
            entry[field]
            for entry in entries
            for field in ("artifact_path", "metadata_path")
            if type(entry) is dict and type(entry.get(field)) is str
        }
        evidence_dir = run_dir / "evidence"
        actual_evidence_paths = set()
        if evidence_dir.exists():
            if evidence_dir.is_symlink() or not evidence_dir.is_dir():
                raise _error("benchmark_run_tampered", "evidence directory is unsafe")
            for path in evidence_dir.iterdir():
                if path.is_symlink() or not path.is_file():
                    raise _error("benchmark_run_tampered", "evidence directory contains an unsafe entry")
                actual_evidence_paths.add(path.relative_to(run_dir).as_posix())
        if actual_evidence_paths != expected_evidence_paths:
            raise _error("benchmark_run_tampered", "evidence directory contains unbound files")
        for artifact in artifacts:
            if type(artifact) is not dict:
                raise _error("benchmark_run_tampered", "summary artifact is invalid")
            try:
                parsed_artifact = Artifact.from_dict(artifact)
            except BenchmarkSchemaError as exc:
                raise _error("benchmark_run_tampered", "summary artifact is invalid") from exc
            pair = by_id.get(parsed_artifact.id)
            if (
                pair is None
                or pair[0].content_sha256 != parsed_artifact.sha256
                or pair[1].get("artifact_path") != parsed_artifact.path
            ):
                raise _error("benchmark_run_tampered", "summary artifact binding does not match")
        receipt = verify_replay_receipt(
            _read_json(run_dir / "replay-receipt.json"),
            expected_scenario_sha256=scenario.scenario_hash,
            expected_run_sha256=summary["run_sha256"],
        )
        if receipt.receipt_sha256 != summary["receipt_sha256"]:
            raise _error("benchmark_run_tampered", "replay receipt binding does not match")
        if canonical_json_sha256([item.to_dict() for item in receipt.steps]) != summary["replay_steps_sha256"]:
            raise _error("benchmark_run_tampered", "replay step history does not match")
        return summary

    def collect(self, run_id: str, submission: BenchmarkSubmission | Mapping[str, Any]) -> dict[str, object]:
        run_dir = self._run_dir(run_id)
        summary = self.verify(run_id)
        if summary.get("status") != "completed":
            raise _error("benchmark_run_incomplete", "only completed benchmark runs can be collected")
        try:
            parsed = submission if isinstance(submission, BenchmarkSubmission) else BenchmarkSubmission.from_dict(submission)
        except BenchmarkSchemaError as exc:
            raise _error("benchmark_submission_invalid", "submission failed schema validation") from exc
        if parsed.scenario_id != summary.get("scenario_id") or parsed.scenario_hash != summary.get("scenario_sha256"):
            raise _error("benchmark_binding_mismatch", "submission belongs to a different scenario")
        if parsed.track != summary.get("track"):
            raise _error("benchmark_binding_mismatch", "submission track differs from its scenario")
        expected_artifacts = summary.get("artifacts")
        expected_coverage = summary.get("coverage")
        if [item.to_dict() for item in parsed.artifacts] != expected_artifacts:
            raise _error("benchmark_binding_mismatch", "submission artifacts differ from runner output")
        if [item.to_dict() for item in parsed.coverage] != expected_coverage:
            raise _error("benchmark_binding_mismatch", "submission coverage differs from runner output")
        manifest = _read_json(run_dir / "evidence-manifest.json")
        verify_evidence_manifest(run_dir, manifest)
        payload = {
            "schema_version": 1,
            "run_sha256": summary["run_sha256"],
            "submission": parsed.to_dict(),
            "verdict": None,
        }
        destination = run_dir / "submission.json"
        with file_lock(run_dir / "run.lock"):
            current_summary = _read_json(run_dir / "summary.json")
            if current_summary != summary:
                raise _error("benchmark_run_tampered", "run changed during collection")
            if destination.exists():
                current = _read_json(destination)
                if current != payload:
                    raise _error("benchmark_run_immutable", "a different submission is already collected")
            else:
                _atomic_json(destination, payload)
        return payload

    def verify_collection(
        self, run_id: str, supplied: Mapping[str, Any]
    ) -> dict[str, object]:
        """Verify a retained collection against its run and persisted counterpart."""
        run_dir = self._run_dir(run_id)
        summary = self.verify(run_id)
        with file_lock(run_dir / "run.lock"):
            if _read_json(run_dir / "summary.json") != summary:
                raise _error("benchmark_run_tampered", "run changed during collection verification")
            path = run_dir / "submission.json"
            if not path.is_file() or path.is_symlink():
                raise _error("benchmark_run_incomplete", "benchmark run has no collected submission")
            current = _read_json(path)
            current = _exact_object(
                current,
                {"schema_version", "run_sha256", "submission", "verdict"},
                "persisted collection",
                code="benchmark_run_tampered",
            )
            if (
                current["schema_version"] != 1
                or current["run_sha256"] != summary["run_sha256"]
                or current["verdict"] is not None
            ):
                raise _error("benchmark_run_tampered", "persisted collection binding is invalid")
            try:
                parsed = BenchmarkSubmission.from_dict(current["submission"])
            except BenchmarkSchemaError as exc:
                raise _error("benchmark_run_tampered", "persisted submission is invalid") from exc
            if (
                parsed.scenario_id != summary["scenario_id"]
                or parsed.scenario_hash != summary["scenario_sha256"]
                or parsed.track != summary["track"]
                or [item.to_dict() for item in parsed.artifacts] != summary["artifacts"]
                or [item.to_dict() for item in parsed.coverage] != summary["coverage"]
            ):
                raise _error(
                    "benchmark_run_tampered",
                    "persisted submission does not match the verified run",
                )
            canonical_json_sha256(current)
            if type(supplied) is not dict or supplied != current:
                raise _error(
                    "benchmark_binding_mismatch",
                    "supplied collection is not the collection persisted for this run",
                )
            return current

    def reconcile_interrupted(self, *, stale_after_seconds: float = 300.0) -> list[str]:
        if isinstance(stale_after_seconds, bool) or not isinstance(stale_after_seconds, (int, float)):
            raise _error("benchmark_runner_invalid", "stale_after_seconds must be a number")
        if stale_after_seconds < 0:
            raise _error("benchmark_runner_invalid", "stale_after_seconds cannot be negative")
        reconciled = []
        for run_dir in sorted(self.root.iterdir()):
            if not run_dir.is_dir() or run_dir.is_symlink() or not (run_dir / "state.json").is_file():
                continue
            task_lock = self._execution_locks.get(run_dir.name)
            if task_lock is not None and task_lock.locked():
                continue
            try:
                with file_lock(run_dir / "execution.lock", timeout=0):
                    with file_lock(run_dir / "run.lock"):
                        state_path = run_dir / "state.json"
                        state = _read_json(state_path)
                        age = max(0.0, time.time() - state_path.stat().st_mtime)
                        if (
                            age >= stale_after_seconds
                            and type(state) is dict
                            and state.get("status") in {"preflight", "running", "finalizing"}
                        ):
                            _atomic_json(
                                state_path,
                                {
                                    "schema_version": 1,
                                    "run_id": run_dir.name,
                                    "status": "interrupted",
                                    "terminal": True,
                                },
                            )
                            reconciled.append(run_dir.name)
            except GolemError as exc:
                if exc.code != "store_lock_timeout":
                    raise
        return reconciled

    def _check_binding(self, scenario: BenchmarkScenario, binding: BenchmarkRunBinding) -> None:
        failures = {}
        expected = {
            "scenario_id": scenario.id,
            "scenario_sha256": scenario.scenario_hash,
            "bundle_id": scenario.fixture.bundle_id,
            "bundle_sha256": scenario.fixture.bundle_sha256,
        }
        for field, value in expected.items():
            if getattr(binding, field) != value:
                failures[field] = {"expected": value, "actual": getattr(binding, field)}
        if binding.expires_at <= int(time.time()):
            failures["expires_at"] = "expired"
        if failures:
            code = "benchmark_binding_expired" if set(failures) == {"expires_at"} else "benchmark_binding_mismatch"
            raise _error(code, "run binding does not match this run", failures=failures)

    def _verify_fixture(
        self,
        scenario: BenchmarkScenario,
        root: Path,
        *,
        deadline_monotonic: float,
        cancel_event: threading.Event | None = None,
    ) -> None:
        if fixture_bundle_sha256(scenario) != scenario.fixture.bundle_sha256:
            raise _error("benchmark_fixture_invalid", "fixture bundle descriptor hash does not match")
        paths: list[tuple[Artifact, Path]] = []
        total_bytes = 0
        for artifact in scenario.fixture.artifacts:
            path = _confined_artifact(root, artifact.path)
            try:
                size = path.stat().st_size
            except OSError as exc:
                raise _error("benchmark_fixture_invalid", "fixture artifact is unavailable") from exc
            if size > MAX_FIXTURE_ARTIFACT_BYTES:
                raise _error(
                    "benchmark_fixture_invalid",
                    "fixture artifact exceeds the 512 MiB limit",
                    artifact_id=artifact.id,
                )
            total_bytes += size
            if total_bytes > MAX_FIXTURE_TOTAL_BYTES:
                raise _error(
                    "benchmark_fixture_invalid",
                    "fixture bundle exceeds the 1 GiB aggregate limit",
                )
            paths.append((artifact, path))
        hashed_bytes = 0
        for artifact, path in paths:
            try:
                result = hash_artifact(
                    path,
                    max_bytes=MAX_FIXTURE_ARTIFACT_BYTES,
                    deadline_monotonic=deadline_monotonic,
                    cancel_event=cancel_event,
                )
            except GolemError as exc:
                if exc.code == "artifact_hash_timeout":
                    raise _error(
                        "benchmark_budget_exceeded",
                        "fixture verification exhausted its wall-clock budget",
                        budget="fixture_preflight",
                    ) from None
                raise
            hashed_bytes += result.byte_size
            if hashed_bytes > MAX_FIXTURE_TOTAL_BYTES:
                raise _error(
                    "benchmark_fixture_invalid",
                    "fixture bundle exceeds the 1 GiB aggregate limit",
                )
            if result.content_sha256 != artifact.sha256:
                raise _error("benchmark_fixture_invalid", "fixture artifact hash does not match", artifact_id=artifact.id)

    def _plan(self, scenario: BenchmarkScenario, binding: BenchmarkRunBinding) -> tuple[_PlanStep, ...]:
        plan = []
        for capability in scenario.capabilities:
            resolved = self.registry.resolve(capability.name, capability.adapter)
            if resolved is None:
                if capability.required:
                    raise _error(
                        "benchmark_adapter_unavailable",
                        "required benchmark capability has no registered adapter",
                        capability=capability.name,
                    )
                plan.append(_PlanStep(capability, None, None))
                continue
            descriptor, factory = resolved
            if descriptor.id not in binding.allowed_adapters:
                raise _error(
                    "benchmark_binding_mismatch",
                    "resolved adapter is not allowed by the run binding",
                    adapter_id=descriptor.id,
                )
            plan.append(_PlanStep(capability, descriptor, factory))
        return tuple(plan)

    def _assert_prepared_identity(self, prepared: PreparedRun) -> None:
        if prepared.run_dir.parent != self.root or prepared.run_dir != self._run_dir(prepared.run_id):
            raise _error("benchmark_runner_invalid", "prepared run does not belong to this runner")

    def _reload_prepared(self, prepared: PreparedRun) -> PreparedRun:
        try:
            scenario = BenchmarkScenario.from_dict(_read_json(prepared.run_dir / "scenario.json"))
        except BenchmarkSchemaError as exc:
            raise _error("benchmark_run_tampered", "persisted scenario is invalid") from exc
        binding = BenchmarkRunBinding.from_dict(_read_json(prepared.run_dir / "run-binding.json"))
        plan = self._plan(scenario, binding)
        persisted_plan = _read_json(prepared.run_dir / "plan.json")
        if (
            prepared.scenario != scenario
            or prepared.binding != binding
            or persisted_plan != [step.public_dict() for step in plan]
        ):
            raise _error("benchmark_run_tampered", "prepared run differs from persisted inputs")
        bundle_root = _safe_directory(prepared.bundle_root)
        return PreparedRun(
            prepared.run_id,
            prepared.run_dir,
            bundle_root,
            scenario,
            binding,
            plan,
        )

    def _run_dir(self, run_id: str) -> Path:
        identifier = _run_identifier(run_id)
        path = self.root / identifier
        try:
            if path.is_symlink():
                raise OSError("symlink")
            resolved = path.resolve(strict=True)
            resolved.relative_to(self.root)
            if not resolved.is_dir():
                raise OSError("not a directory")
            return resolved
        except (OSError, ValueError) as exc:
            raise _error("benchmark_run_not_found", "benchmark run does not exist", run_id=identifier) from exc

    def _transition(
        self, prepared: PreparedRun, status: str, *, expected: set[str] | None = None
    ) -> None:
        with file_lock(prepared.run_dir / "run.lock"):
            current = self.status(prepared.run_id)
            if current["terminal"]:
                raise _error("benchmark_run_immutable", "terminal benchmark state cannot change")
            if expected is not None and current["status"] not in expected:
                raise _error(
                    "benchmark_run_immutable",
                    "benchmark run is not in the expected state",
                    expected=sorted(expected),
                    actual=current["status"],
                )
            _atomic_json(
                prepared.run_dir / "state.json",
                {"schema_version": 1, "run_id": prepared.run_id, "status": status, "terminal": False},
            )

    def _event(self, prepared: PreparedRun, event: str, **details: object) -> None:
        path = prepared.run_dir / "events.json"
        with file_lock(prepared.run_dir / "run.lock"):
            values = _read_json(path)
            if type(values) is not list or len(values) > 4096:
                raise _error("benchmark_runner_invalid", "benchmark event journal is invalid")
            values.append({"sequence": len(values) + 1, "event": event, **details})
            _atomic_json(path, values)

    @staticmethod
    async def _await_finalization(operation: Any) -> dict[str, object]:
        task = asyncio.create_task(operation)
        while not task.done():
            try:
                await asyncio.shield(task)
            except asyncio.CancelledError:
                continue
        return task.result()

    def _capture_partial(
        self,
        index: int,
        step: _PlanStep,
        request: AdapterRequest,
        context: AdapterContext,
        run_dir: Path,
        coverage: list[dict[str, object]],
        observations: list[dict[str, object]],
        artifacts: list[Artifact],
        manifest_entries: list[dict[str, str]],
        receipts: list[ReplayStepReceipt],
    ) -> None:
        emitted = context.emitted_artifacts
        known_artifacts = {item.id for item in artifacts}
        artifacts.extend(item for item in emitted if item.id not in known_artifacts)
        known_entries = {item["evidence_id"] for item in manifest_entries}
        manifest_entries.extend(
            item for item in context.manifest_entries if item["evidence_id"] not in known_entries
        )
        ids = [item.id for item in emitted]
        if not any(item["capability"] == step.capability.name for item in coverage):
            coverage.append(
                {
                    "capability": step.capability.name,
                    "adapter": step.descriptor.id if step.descriptor else None,
                    "status": "blocked",
                    "artifact_refs": ids,
                }
            )
            observations.append(
                {
                    "capability": step.capability.name,
                    "adapter": step.descriptor.id if step.descriptor else None,
                    "status": "blocked",
                    "facts": [],
                    "artifact_ids": ids,
                }
            )
        if not any(item.step_id == f"step-{index + 1:04d}" for item in receipts):
            evidence = self._references_for(run_dir, context.manifest_entries)
            receipts.append(
                ReplayStepReceipt.from_dict(
                    {
                        "step_id": f"step-{index + 1:04d}",
                        "operation": step.capability.name,
                        "status": "failed",
                        "input_sha256": canonical_json_sha256(request.to_dict()),
                        "output_sha256": None,
                        "evidence": [item.to_dict() for item in evidence],
                    }
                )
            )

    def _references_for(
        self, run_dir: Path, entries: Sequence[Mapping[str, object]]
    ) -> tuple[EvidenceReference, ...]:
        manifest = build_evidence_manifest(run_dir, entries)
        return verify_evidence_manifest(run_dir, manifest)

    async def _finalize_terminal(
        self,
        prepared: PreparedRun,
        status: str,
        ledger: _BudgetLedger,
        coverage: list[dict[str, object]],
        observations: list[dict[str, object]],
        artifacts: list[Artifact],
        manifest_entries: list[dict[str, str]],
        receipts: list[ReplayStepReceipt],
        *,
        error_code: str | None = None,
    ) -> dict[str, object]:
        self._transition(prepared, "finalizing", expected={"preflight", "running", "finalizing"})
        manifest = build_evidence_manifest(prepared.run_dir, manifest_entries)
        verify_evidence_manifest(prepared.run_dir, manifest)
        _atomic_json(prepared.run_dir / "evidence-manifest.json", manifest)
        replay_steps_sha256 = canonical_json_sha256([item.to_dict() for item in receipts])
        deterministic = {
            "schema_version": 1,
            "scenario_id": prepared.scenario.id,
            "scenario_sha256": prepared.scenario.scenario_hash,
            "track": prepared.scenario.track,
            "bundle_id": prepared.scenario.fixture.bundle_id,
            "bundle_sha256": prepared.scenario.fixture.bundle_sha256,
            "run_binding_sha256": prepared.binding.binding_sha256,
            "status": status,
            "coverage": coverage,
            "observations": observations,
            "artifacts": [item.to_dict() for item in artifacts],
            "budget_usage": ledger.to_dict(),
            "error_code": error_code,
            "evidence_manifest_sha256": canonical_json_sha256(manifest),
            "replay_steps_sha256": replay_steps_sha256,
            "plan_sha256": canonical_json_sha256(_read_json(prepared.run_dir / "plan.json")),
            "events_sha256": canonical_json_sha256(_read_json(prepared.run_dir / "events.json")),
        }
        run_sha256 = canonical_json_sha256(deterministic)
        receipt = ReplayReceipt.create(
            scenario_sha256=prepared.scenario.scenario_hash,
            run_sha256=run_sha256,
            steps=receipts,
        )
        verify_replay_receipt(receipt)
        _atomic_json(prepared.run_dir / "replay-receipt.json", receipt.to_dict())
        summary = {
            **deterministic,
            "run_id": prepared.run_id,
            "run_sha256": run_sha256,
            "receipt_sha256": receipt.receipt_sha256,
            "verdict": None,
        }
        canonical_json_sha256(summary, max_bytes=4 * 1024 * 1024)
        _atomic_json(prepared.run_dir / "summary.json", summary)
        with file_lock(prepared.run_dir / "run.lock"):
            _atomic_json(
                prepared.run_dir / "state.json",
                {"schema_version": 1, "run_id": prepared.run_id, "status": status, "terminal": True},
            )
        return summary
