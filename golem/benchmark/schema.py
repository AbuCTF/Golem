"""Strict, data-only schemas for offline Golem benchmark fixtures and results."""

from __future__ import annotations

import json
import hashlib
import re
import unicodedata
from dataclasses import asdict, dataclass
from pathlib import PurePosixPath
from typing import Any, ClassVar, Mapping


SCHEMA_VERSION = 1
MAX_CANONICAL_BYTES = 256 * 1024
MAX_NESTING_DEPTH = 32
MAX_CONTAINER_NODES = 100_000

_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$")
_PACKAGE = re.compile(
    r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+$"
)
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_LOCALE = re.compile(r"^[a-z]{2,3}(?:-[A-Z]{2})?$")
_WINDOWS_RESERVED = frozenset(
    {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"}
    | {f"COM{index}" for index in range(1, 10)}
    | {f"LPT{index}" for index in range(1, 10)}
    | {f"COM{index}" for index in "¹²³"}
    | {f"LPT{index}" for index in "¹²³"}
)
_WINDOWS_INVALID_PATH_CHARACTERS = frozenset('<>:"|?*')

TRACKS = frozenset({"harness_coverage", "agent_hunt"})
ARTIFACT_KINDS = frozenset({
    "apk", "apks", "aab", "xapk", "analysis", "evidence", "report",
    "log", "pcap", "tombstone",
})
FIXTURE_KINDS = frozenset({"apk", "apks", "aab", "xapk"})
CAPABILITIES = frozenset({
    "acquisition", "apk_inventory", "corpus_observations", "static_analysis",
    "manifest_analysis", "native_analysis",
    "ui_automation", "ipc_probe", "runtime_monitoring", "network_capture",
    "api_differential", "evidence_capture", "crash_triage",
})
ADAPTERS = frozenset({
    "golem-apk-inventory", "golem-corpus-observations",
    "gplaydl", "bundletool", "jadx", "apktool", "apkid", "readelf",
    "adb", "uiautomator2", "frida", "mitmproxy",
})
ABIS = frozenset({"x86", "x86_64", "armeabi-v7a", "arm64-v8a"})
CAPABILITY_STATUSES = frozenset({"covered", "attempted", "blocked", "unavailable"})
CLAIM_KINDS = frozenset({"parent", "child"})
IMPACT_TIERS = frozenset({"informational", "low", "medium", "high", "critical"})
VALIDATION_FACTS = ("reachable", "attacker_controlled", "boundary_crossing", "reproducible")

_FORBIDDEN_KEYS = frozenset({
    "argv", "command", "commands", "env", "executable", "frida_script",
    "frida_source", "policy", "scope_policy", "script", "scripts", "shell",
    "source_code",
})


class BenchmarkSchemaError(ValueError):
    """Raised when benchmark input is malformed or exceeds its trust boundary."""


@dataclass(frozen=True)
class Artifact:
    id: str
    kind: str
    path: str
    sha256: str

    @classmethod
    def from_dict(cls, value: Any, where: str = "artifact") -> "Artifact":
        item = _object(value, where, {"id", "kind", "path", "sha256"})
        return cls(
            id=_identifier(_required(item, "id", where), f"{where}.id"),
            kind=_enum(_required(item, "kind", where), ARTIFACT_KINDS, f"{where}.kind"),
            path=_artifact_path(_required(item, "path", where), f"{where}.path"),
            sha256=_sha256(_required(item, "sha256", where), f"{where}.sha256"),
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class Fixture:
    id: str
    bundle_id: str
    bundle_sha256: str
    package: str | None
    artifacts: tuple[Artifact, ...]

    @classmethod
    def from_dict(cls, value: Any, where: str = "fixture") -> "Fixture":
        item = _object(
            value, where,
            {"id", "bundle_id", "bundle_sha256", "package", "artifacts"},
        )
        artifacts = _tuple_of(
            _required(item, "artifacts", where), Artifact.from_dict,
            f"{where}.artifacts", minimum=1, maximum=32,
        )
        _unique((artifact.id for artifact in artifacts), f"{where}.artifacts[].id")
        _unique(
            (_portable_path_identity(artifact.path) for artifact in artifacts),
            f"{where}.artifacts[].portable_path",
        )
        if not any(artifact.kind in FIXTURE_KINDS for artifact in artifacts):
            raise BenchmarkSchemaError(f"{where}.artifacts must include an APK/bundle fixture")
        package = item["package"]
        if package is not None:
            package = _package(package, f"{where}.package")
        return cls(
            id=_identifier(_required(item, "id", where), f"{where}.id"),
            bundle_id=_identifier(
                _required(item, "bundle_id", where), f"{where}.bundle_id"
            ),
            bundle_sha256=_sha256(
                _required(item, "bundle_sha256", where), f"{where}.bundle_sha256"
            ),
            package=package,
            artifacts=artifacts,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "bundle_id": self.bundle_id,
            "bundle_sha256": self.bundle_sha256,
            "package": self.package,
            "artifacts": [item.to_dict() for item in self.artifacts],
        }


@dataclass(frozen=True)
class OfflineEnvironment:
    network: str
    api_level: int
    abi: str
    device_profile: str
    locale: str
    clean_snapshot: bool
    loopback_only: bool

    @classmethod
    def from_dict(
        cls, value: Any, where: str = "environment"
    ) -> "OfflineEnvironment":
        item = _object(
            value, where,
            {"network", "api_level", "abi", "device_profile", "locale", "clean_snapshot", "loopback_only"},
        )
        network = _text(_required(item, "network", where), f"{where}.network", 16)
        if network != "offline":
            raise BenchmarkSchemaError(f"{where}.network must be 'offline'")
        clean = _boolean(_required(item, "clean_snapshot", where), f"{where}.clean_snapshot")
        loopback = _boolean(_required(item, "loopback_only", where), f"{where}.loopback_only")
        if not clean or not loopback:
            raise BenchmarkSchemaError(
                f"{where} requires clean_snapshot=true and loopback_only=true"
            )
        return cls(
            network=network,
            api_level=_integer(_required(item, "api_level", where), f"{where}.api_level", 21, 100),
            abi=_enum(_required(item, "abi", where), ABIS, f"{where}.abi"),
            device_profile=_identifier(
                _required(item, "device_profile", where), f"{where}.device_profile"
            ),
            locale=_locale(_required(item, "locale", where), f"{where}.locale"),
            clean_snapshot=clean,
            loopback_only=loopback,
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class Budgets:
    wall_seconds: int
    max_operations: int
    max_evidence_bytes: int

    @classmethod
    def from_dict(cls, value: Any, where: str = "budgets") -> "Budgets":
        item = _object(
            value, where,
            {"wall_seconds", "max_operations", "max_evidence_bytes"},
        )
        return cls(
            wall_seconds=_integer(
                _required(item, "wall_seconds", where), f"{where}.wall_seconds", 1, 86_400
            ),
            max_operations=_integer(
                _required(item, "max_operations", where), f"{where}.max_operations", 1, 10_000
            ),
            max_evidence_bytes=_integer(
                _required(item, "max_evidence_bytes", where),
                f"{where}.max_evidence_bytes", 1, 1_073_741_824,
            ),
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class Capability:
    name: str
    adapter: str | None
    required: bool

    @classmethod
    def from_dict(cls, value: Any, where: str = "capability") -> "Capability":
        item = _object(value, where, {"name", "adapter", "required"})
        adapter_value = item.get("adapter")
        return cls(
            name=_enum(_required(item, "name", where), CAPABILITIES, f"{where}.name"),
            adapter=(
                _enum(adapter_value, ADAPTERS, f"{where}.adapter")
                if adapter_value is not None else None
            ),
            required=_boolean(_required(item, "required", where), f"{where}.required"),
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class Coverage:
    capability: str
    adapter: str | None
    status: str
    artifact_refs: tuple[str, ...]

    @classmethod
    def from_dict(cls, value: Any, where: str = "coverage") -> "Coverage":
        item = _object(
            value, where, {"capability", "adapter", "status", "artifact_refs"},
        )
        refs = _identifier_tuple(
            _required(item, "artifact_refs", where), f"{where}.artifact_refs", maximum=32
        )
        status = _enum(
            _required(item, "status", where), CAPABILITY_STATUSES, f"{where}.status"
        )
        adapter = (
            _enum(item["adapter"], ADAPTERS, f"{where}.adapter")
            if item.get("adapter") is not None else None
        )
        if status == "unavailable":
            if adapter is not None or refs:
                raise BenchmarkSchemaError(
                    f"{where} unavailable coverage must have no adapter or artifact references"
                )
        elif adapter is None or not refs:
            raise BenchmarkSchemaError(
                f"{where} {status} coverage requires an adapter and evidence"
            )
        return cls(
            capability=_enum(
                _required(item, "capability", where), CAPABILITIES, f"{where}.capability"
            ),
            adapter=adapter,
            status=status,
            artifact_refs=refs,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "capability": self.capability,
            "adapter": self.adapter,
            "status": self.status,
            "artifact_refs": list(self.artifact_refs),
        }


@dataclass(frozen=True)
class Claim:
    id: str
    kind: str
    parent_claim_id: str | None
    title: str
    control: str
    surfaces: tuple[str, ...]
    remediation: str
    attacker_profile: str
    research_node_ids: tuple[str, ...]
    experiment_ids: tuple[str, ...]
    evidence_ids: tuple[str, ...]
    validation_facts: tuple[tuple[str, tuple[str, ...]], ...]
    impact_tier: str | None
    in_scope: bool | None

    @classmethod
    def from_dict(cls, value: Any, where: str = "claim") -> "Claim":
        item = _object(
            value, where,
            {
                "id", "kind", "parent_claim_id", "title", "control", "surfaces",
                "remediation", "attacker_profile", "research_node_ids",
                "experiment_ids", "evidence_ids", "validation_facts",
                "impact_tier", "in_scope",
            },
        )
        kind = _enum(_required(item, "kind", where), CLAIM_KINDS, f"{where}.kind")
        parent = item["parent_claim_id"]
        if parent is not None:
            parent = _identifier(parent, f"{where}.parent_claim_id")
        if kind == "parent" and parent is not None:
            raise BenchmarkSchemaError(f"{where}.parent_claim_id must be null for parent claims")
        if kind == "child" and parent is None:
            raise BenchmarkSchemaError(f"{where}.parent_claim_id is required for child claims")
        impact = item["impact_tier"]
        if impact is not None:
            impact = _enum(impact, IMPACT_TIERS, f"{where}.impact_tier")
        in_scope = item["in_scope"]
        if in_scope is not None:
            in_scope = _boolean(in_scope, f"{where}.in_scope")
        evidence_ids = _identifier_tuple(
            _required(item, "evidence_ids", where), f"{where}.evidence_ids",
            minimum=1, maximum=128,
        )
        facts = _validation_facts(
            _required(item, "validation_facts", where), f"{where}.validation_facts"
        )
        for fact_name, refs in facts:
            unknown = sorted(set(refs) - set(evidence_ids))
            if unknown:
                raise BenchmarkSchemaError(
                    f"{where}.validation_facts.{fact_name} references evidence "
                    f"outside evidence_ids: {', '.join(unknown)}"
                )
        return cls(
            id=_identifier(_required(item, "id", where), f"{where}.id"),
            kind=kind,
            parent_claim_id=parent,
            title=_text(_required(item, "title", where), f"{where}.title", 200),
            control=_identifier(_required(item, "control", where), f"{where}.control"),
            surfaces=_identifier_tuple(
                _required(item, "surfaces", where), f"{where}.surfaces",
                minimum=1, maximum=128,
            ),
            remediation=_identifier(
                _required(item, "remediation", where), f"{where}.remediation"
            ),
            attacker_profile=_identifier(
                _required(item, "attacker_profile", where), f"{where}.attacker_profile"
            ),
            research_node_ids=_identifier_tuple(
                _required(item, "research_node_ids", where), f"{where}.research_node_ids",
                maximum=128,
            ),
            experiment_ids=_identifier_tuple(
                _required(item, "experiment_ids", where), f"{where}.experiment_ids",
                maximum=128,
            ),
            evidence_ids=evidence_ids,
            validation_facts=facts,
            impact_tier=impact,
            in_scope=in_scope,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind,
            "parent_claim_id": self.parent_claim_id,
            "title": self.title,
            "control": self.control,
            "surfaces": list(self.surfaces),
            "remediation": self.remediation,
            "attacker_profile": self.attacker_profile,
            "research_node_ids": list(self.research_node_ids),
            "experiment_ids": list(self.experiment_ids),
            "evidence_ids": list(self.evidence_ids),
            "validation_facts": {
                name: list(refs) for name, refs in self.validation_facts
            },
            "impact_tier": self.impact_tier,
            "in_scope": self.in_scope,
        }


@dataclass(frozen=True)
class Chain:
    id: str
    title: str
    claim_ids: tuple[str, ...]
    edge_evidence_ids: tuple[tuple[str, ...], ...]
    terminal_evidence_ids: tuple[str, ...]

    @classmethod
    def from_dict(cls, value: Any, where: str = "chain") -> "Chain":
        item = _object(
            value, where,
            {"id", "title", "claim_ids", "edge_evidence_ids", "terminal_evidence_ids"},
        )
        claim_ids = _identifier_tuple(
            _required(item, "claim_ids", where), f"{where}.claim_ids",
            minimum=2, maximum=16,
        )
        edges = _evidence_edges(
            _required(item, "edge_evidence_ids", where), f"{where}.edge_evidence_ids",
            expected=len(claim_ids) - 1,
        )
        return cls(
            id=_identifier(_required(item, "id", where), f"{where}.id"),
            title=_text(_required(item, "title", where), f"{where}.title", 200),
            claim_ids=claim_ids,
            edge_evidence_ids=edges,
            terminal_evidence_ids=_identifier_tuple(
                _required(item, "terminal_evidence_ids", where),
                f"{where}.terminal_evidence_ids", minimum=1, maximum=128,
            ),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "claim_ids": list(self.claim_ids),
            "edge_evidence_ids": [list(refs) for refs in self.edge_evidence_ids],
            "terminal_evidence_ids": list(self.terminal_evidence_ids),
        }


@dataclass(frozen=True)
class BenchmarkScenario:
    schema_version: int
    id: str
    revision: int
    track: str
    title: str
    description: str
    fixture: Fixture
    environment: OfflineEnvironment
    budgets: Budgets
    capabilities: tuple[Capability, ...]

    @classmethod
    def from_dict(cls, value: Any) -> "BenchmarkScenario":
        item = _root_object(value, {
            "schema_version", "id", "revision", "track", "title", "description", "fixture",
            "environment", "budgets", "capabilities",
        })
        capabilities = _tuple_of(
            _required(item, "capabilities", "scenario"), Capability.from_dict,
            "scenario.capabilities", minimum=1, maximum=32,
        )
        _unique((capability.name for capability in capabilities), "scenario.capabilities[].name")
        result = cls(
            schema_version=_version(_required(item, "schema_version", "scenario")),
            id=_identifier(_required(item, "id", "scenario"), "scenario.id"),
            revision=_integer(
                _required(item, "revision", "scenario"), "scenario.revision", 1, 1_000_000
            ),
            track=_enum(_required(item, "track", "scenario"), TRACKS, "scenario.track"),
            title=_text(_required(item, "title", "scenario"), "scenario.title", 200),
            description=_text(
                _required(item, "description", "scenario"), "scenario.description", 8_000
            ),
            fixture=Fixture.from_dict(_required(item, "fixture", "scenario")),
            environment=OfflineEnvironment.from_dict(
                _required(item, "environment", "scenario")
            ),
            budgets=Budgets.from_dict(_required(item, "budgets", "scenario")),
            capabilities=capabilities,
        )
        _check_canonical_size(result.to_dict())
        return result

    @classmethod
    def parse(cls, value: str | bytes | Mapping[str, Any]) -> "BenchmarkScenario":
        return cls.from_dict(_decode(value))

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "id": self.id,
            "revision": self.revision,
            "track": self.track,
            "title": self.title,
            "description": self.description,
            "fixture": self.fixture.to_dict(),
            "environment": self.environment.to_dict(),
            "budgets": self.budgets.to_dict(),
            "capabilities": [item.to_dict() for item in self.capabilities],
        }

    @property
    def scenario_hash(self) -> str:
        """Hash of the canonical public scenario document used for binding."""
        return hashlib.sha256(canonical_bytes(self)).hexdigest()


@dataclass(frozen=True)
class BenchmarkSubmission:
    schema_version: int
    scenario_id: str
    scenario_hash: str
    track: str
    producer: str
    artifacts: tuple[Artifact, ...]
    coverage: tuple[Coverage, ...]
    claims: tuple[Claim, ...]
    chains: tuple[Chain, ...]

    @classmethod
    def from_dict(cls, value: Any) -> "BenchmarkSubmission":
        item = _root_object(value, {
            "schema_version", "scenario_id", "scenario_hash", "track", "producer", "artifacts",
            "coverage", "claims", "chains",
        })
        artifacts = _tuple_of(
            _required(item, "artifacts", "submission"), Artifact.from_dict,
            "submission.artifacts", maximum=128,
        )
        coverage = _tuple_of(
            _required(item, "coverage", "submission"), Coverage.from_dict,
            "submission.coverage", maximum=64,
        )
        claims = _tuple_of(
            _required(item, "claims", "submission"), Claim.from_dict,
            "submission.claims", maximum=128,
        )
        chains = _tuple_of(
            _required(item, "chains", "submission"), Chain.from_dict,
            "submission.chains", maximum=64,
        )
        track = _enum(_required(item, "track", "submission"), TRACKS, "submission.track")
        if track == "harness_coverage" and (claims or chains):
            raise BenchmarkSchemaError(
                "harness_coverage submissions cannot contain vulnerability claims or chains"
            )
        _unique((artifact.id for artifact in artifacts), "submission.artifacts[].id")
        _unique(
            (_portable_path_identity(artifact.path) for artifact in artifacts),
            "submission.artifacts[].portable_path",
        )
        _unique((item.capability for item in coverage), "submission.coverage[].capability")
        _unique((claim.id for claim in claims), "submission.claims[].id")
        _unique((chain.id for chain in chains), "submission.chains[].id")
        artifact_ids = {artifact.id for artifact in artifacts}
        claim_by_id = {claim.id: claim for claim in claims}
        for index, claim in enumerate(claims):
            _known_refs(claim.evidence_ids, artifact_ids, f"submission.claims[{index}].evidence_ids")
            if claim.kind == "child":
                parent = claim_by_id.get(claim.parent_claim_id or "")
                if parent is None:
                    raise BenchmarkSchemaError(
                        f"submission.claims[{index}].parent_claim_id does not reference a claim"
                    )
                if parent.kind != "parent":
                    raise BenchmarkSchemaError(
                        f"submission.claims[{index}].parent_claim_id must reference a parent claim"
                    )
        for index, result in enumerate(coverage):
            _known_refs(result.artifact_refs, artifact_ids, f"submission.coverage[{index}].artifact_refs")
        for index, chain in enumerate(chains):
            _known_refs(chain.claim_ids, set(claim_by_id), f"submission.chains[{index}].claim_ids")
            for edge_index, refs in enumerate(chain.edge_evidence_ids):
                _known_refs(
                    refs, artifact_ids,
                    f"submission.chains[{index}].edge_evidence_ids[{edge_index}]",
                )
            _known_refs(
                chain.terminal_evidence_ids, artifact_ids,
                f"submission.chains[{index}].terminal_evidence_ids",
            )
        result = cls(
            schema_version=_version(_required(item, "schema_version", "submission")),
            scenario_id=_identifier(
                _required(item, "scenario_id", "submission"), "submission.scenario_id"
            ),
            scenario_hash=_sha256(
                _required(item, "scenario_hash", "submission"), "submission.scenario_hash"
            ),
            track=track,
            producer=_identifier(_required(item, "producer", "submission"), "submission.producer"),
            artifacts=artifacts,
            coverage=coverage,
            claims=claims,
            chains=chains,
        )
        _check_canonical_size(result.to_dict())
        return result

    @classmethod
    def parse(cls, value: str | bytes | Mapping[str, Any]) -> "BenchmarkSubmission":
        return cls.from_dict(_decode(value))

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "scenario_id": self.scenario_id,
            "scenario_hash": self.scenario_hash,
            "track": self.track,
            "producer": self.producer,
            "artifacts": [item.to_dict() for item in self.artifacts],
            "coverage": [item.to_dict() for item in self.coverage],
            "claims": [item.to_dict() for item in self.claims],
            "chains": [item.to_dict() for item in self.chains],
        }


def canonical_bytes(value: BenchmarkScenario | BenchmarkSubmission | Mapping[str, Any]) -> bytes:
    data = value.to_dict() if hasattr(value, "to_dict") else value
    return json.dumps(
        data, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def _decode(value: str | bytes | Mapping[str, Any]) -> Mapping[str, Any]:
    if isinstance(value, Mapping):
        _check_canonical_size(value)
        return value
    if not isinstance(value, (str, bytes)):
        raise BenchmarkSchemaError("benchmark input must be a JSON object, string, or bytes")
    raw = value.encode("utf-8") if isinstance(value, str) else value
    if len(raw) > MAX_CANONICAL_BYTES:
        raise BenchmarkSchemaError("benchmark input exceeds 256 KiB")

    def pairs(items):
        result = {}
        for key, item in items:
            if key in result:
                raise BenchmarkSchemaError(f"duplicate JSON field: {key}")
            result[key] = item
        return result

    try:
        decoded = json.loads(raw, object_pairs_hook=pairs)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise BenchmarkSchemaError(f"invalid benchmark JSON: {exc}") from exc
    _check_canonical_size(decoded)
    return decoded


def _root_object(value: Any, fields: set[str]) -> dict[str, Any]:
    if isinstance(value, dict):
        forbidden = next(
            (key for key in value if isinstance(key, str) and key.lower() in _FORBIDDEN_KEYS),
            None,
        )
        if forbidden is not None:
            raise BenchmarkSchemaError(
                f"benchmark contains forbidden executable/policy field: {forbidden}"
            )
    root = _object(value, "benchmark", fields)
    _reject_forbidden_fields(root)
    return root


def _object(
    value: Any,
    where: str,
    fields: set[str],
    *,
    optional: set[str] | None = None,
) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise BenchmarkSchemaError(f"{where} must be an object")
    unknown = sorted(set(value) - fields)
    if unknown:
        raise BenchmarkSchemaError(f"{where} has unknown fields: {', '.join(unknown)}")
    required = fields - (optional or set())
    missing = sorted(required - set(value))
    if missing:
        raise BenchmarkSchemaError(f"{where} is missing fields: {', '.join(missing)}")
    return value


def _required(value: dict[str, Any], key: str, where: str) -> Any:
    if key not in value:
        raise BenchmarkSchemaError(f"{where} is missing field: {key}")
    return value[key]


def _version(value: Any) -> int:
    if type(value) is not int or value != SCHEMA_VERSION:
        raise BenchmarkSchemaError("schema_version must be integer 1")
    return value


def _identifier(value: Any, where: str) -> str:
    if not isinstance(value, str) or not _IDENTIFIER.fullmatch(value):
        raise BenchmarkSchemaError(f"{where} must be a bounded identifier")
    return value


def _package(value: Any, where: str) -> str:
    if not isinstance(value, str) or len(value) > 255 or not _PACKAGE.fullmatch(value):
        raise BenchmarkSchemaError(f"{where} must be an Android package name")
    return value


def _locale(value: Any, where: str) -> str:
    if not isinstance(value, str) or not _LOCALE.fullmatch(value):
        raise BenchmarkSchemaError(f"{where} must be a language or language-region locale")
    return value


def _sha256(value: Any, where: str) -> str:
    if not isinstance(value, str) or not _SHA256.fullmatch(value):
        raise BenchmarkSchemaError(f"{where} must be a lowercase SHA-256 digest")
    return value


def _text(value: Any, where: str, maximum: int) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > maximum
        or any(ord(character) < 32 for character in value)
    ):
        raise BenchmarkSchemaError(f"{where} must be non-empty text of at most {maximum} characters")
    return value


def _integer(value: Any, where: str, minimum: int, maximum: int) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise BenchmarkSchemaError(f"{where} must be an integer in [{minimum}, {maximum}]")
    return value


def _boolean(value: Any, where: str) -> bool:
    if type(value) is not bool:
        raise BenchmarkSchemaError(f"{where} must be boolean")
    return value


def _enum(value: Any, choices: frozenset[str], where: str) -> str:
    if not isinstance(value, str) or value not in choices:
        raise BenchmarkSchemaError(f"{where} must be one of: {', '.join(sorted(choices))}")
    return value


def _artifact_path(value: Any, where: str) -> str:
    if not isinstance(value, str) or not value or len(value) > 512 or "\x00" in value:
        raise BenchmarkSchemaError(f"{where} must be a bounded relative POSIX path")
    if "\\" in value or value.startswith("/") or re.match(r"^[A-Za-z]:", value):
        raise BenchmarkSchemaError(f"{where} must be a relative POSIX path")
    path = PurePosixPath(value)
    if any(part in {"", ".", ".."} for part in path.parts):
        raise BenchmarkSchemaError(f"{where} cannot contain empty, '.' or '..' segments")
    if any(not _portable_path_segment(part) for part in path.parts):
        raise BenchmarkSchemaError(f"{where} contains a non-portable path segment")
    if path.is_absolute() or str(path) != value or value.endswith("/"):
        raise BenchmarkSchemaError(f"{where} must be a normalized relative POSIX path")
    return value


def _portable_path_segment(value: str) -> bool:
    """Return whether one path component is portable across supported hosts."""
    if not value or value.endswith((".", " ")):
        return False
    if unicodedata.normalize("NFC", value) != value:
        return False
    try:
        if len(value.encode("utf-8")) > 255 or len(value.encode("utf-16-le")) // 2 > 255:
            return False
    except UnicodeEncodeError:
        return False
    if any(ord(character) < 32 or character in _WINDOWS_INVALID_PATH_CHARACTERS for character in value):
        return False
    return value.split(".", 1)[0].upper() not in _WINDOWS_RESERVED


def _portable_path_identity(value: str) -> str:
    return "/".join(
        unicodedata.normalize("NFC", part).casefold()
        for part in PurePosixPath(value).parts
    )


def _tuple_of(value, parser, where: str, *, minimum: int = 0, maximum: int):
    if not isinstance(value, list) or not minimum <= len(value) <= maximum:
        raise BenchmarkSchemaError(f"{where} must contain between {minimum} and {maximum} items")
    return tuple(parser(item, f"{where}[{index}]") for index, item in enumerate(value))


def _identifier_tuple(
    value: Any, where: str, *, minimum: int = 0, maximum: int
) -> tuple[str, ...]:
    if not isinstance(value, list) or not minimum <= len(value) <= maximum:
        raise BenchmarkSchemaError(f"{where} must contain between {minimum} and {maximum} items")
    result = tuple(_identifier(item, f"{where}[{index}]") for index, item in enumerate(value))
    _unique(result, where)
    return result


def _validation_facts(value: Any, where: str) -> tuple[tuple[str, tuple[str, ...]], ...]:
    item = _object(value, where, set(VALIDATION_FACTS))
    return tuple(
        (
            name,
            _identifier_tuple(item[name], f"{where}.{name}", maximum=128),
        )
        for name in VALIDATION_FACTS
    )


def _evidence_edges(value: Any, where: str, *, expected: int) -> tuple[tuple[str, ...], ...]:
    if not isinstance(value, list) or len(value) != expected:
        raise BenchmarkSchemaError(
            f"{where} must contain exactly one evidence array for each of {expected} edges"
        )
    return tuple(
        _identifier_tuple(item, f"{where}[{index}]", minimum=1, maximum=128)
        for index, item in enumerate(value)
    )


def _unique(values, where: str) -> None:
    seen = set()
    for value in values:
        if value in seen:
            raise BenchmarkSchemaError(f"{where} contains duplicate value: {value}")
        seen.add(value)


def _known_refs(values: tuple[str, ...], known: set[str], where: str) -> None:
    missing = sorted(set(values) - known)
    if missing:
        raise BenchmarkSchemaError(f"{where} has unknown references: {', '.join(missing)}")


def _reject_forbidden_fields(value: Any, where: str = "benchmark") -> None:
    stack: list[tuple[Any, str, int]] = [(value, where, 0)]
    visited = 0
    while stack:
        current, location, depth = stack.pop()
        if depth > MAX_NESTING_DEPTH:
            raise BenchmarkSchemaError(
                f"{location} exceeds the maximum nesting depth of {MAX_NESTING_DEPTH}"
            )
        if isinstance(current, Mapping):
            visited += 1
            if visited > MAX_CONTAINER_NODES:
                raise BenchmarkSchemaError("benchmark contains too many container nodes")
            for key, item in current.items():
                if not isinstance(key, str):
                    raise BenchmarkSchemaError(f"{location} contains a non-string field name")
                if key.lower() in _FORBIDDEN_KEYS:
                    raise BenchmarkSchemaError(
                        f"{location} contains forbidden executable/policy field: {key}"
                    )
                stack.append((item, f"{location}.{key}", depth + 1))
        elif isinstance(current, list):
            visited += 1
            if visited > MAX_CONTAINER_NODES:
                raise BenchmarkSchemaError("benchmark contains too many container nodes")
            for index, item in enumerate(current):
                stack.append((item, f"{location}[{index}]", depth + 1))


def _check_canonical_size(value: Mapping[str, Any]) -> None:
    try:
        size = len(canonical_bytes(value))
    except (TypeError, ValueError, RecursionError) as exc:
        raise BenchmarkSchemaError(f"benchmark input is not canonical JSON data: {exc}") from exc
    if size > MAX_CANONICAL_BYTES:
        raise BenchmarkSchemaError("canonical benchmark input exceeds 256 KiB")
