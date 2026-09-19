"""Bounded Android exploit-pattern retrieval and reproduction contracts.

The atlas is data-only. It does not fetch reports, execute reproduction steps,
or turn a pattern match into a vulnerability verdict.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
from typing import Any, Iterable, Mapping
from urllib.parse import urlsplit

from golem.errors import GolemError

SCHEMA_VERSION = 1
MAX_DOCUMENT_BYTES = 256 * 1024
MAX_PATTERNS = 2048
MAX_SEARCH_RESULTS = 20
_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$")
_PACKAGE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_TOKEN = re.compile(r"[a-z0-9][a-z0-9_+-]{1,63}")

ATTACKER_MODELS = frozenset(
    {
        "remote_content",
        "remote_network",
        "local_app",
        "local_user",
        "physical_access",
        "supply_chain",
    }
)
SURFACES = frozenset(
    {
        "activity",
        "service",
        "receiver",
        "provider",
        "deep_link",
        "pending_intent",
        "webview",
        "file",
        "database",
        "native",
        "dynamic_code",
        "network",
        "authentication",
        "backup",
        "clipboard",
        "notification",
        "serialization",
        "archive",
    }
)
STAGE_KINDS = frozenset(
    {"entry", "transform", "trust_boundary", "privileged_sink", "postcondition"}
)
IMPACT_CATEGORIES = frozenset(
    {
        "unauthorized_action",
        "sensitive_data_access",
        "sensitive_data_modification",
        "code_execution",
        "account_takeover",
        "financial_loss",
        "denial_of_service",
        "security_boundary_bypass",
    }
)
EVIDENCE_KINDS = frozenset(
    {
        "manifest",
        "source",
        "slice",
        "runtime_event",
        "ipc_replay",
        "ui_state",
        "network_trace",
        "filesystem_diff",
        "database_diff",
        "crash",
        "tombstone",
        "control",
    }
)
CAPABILITIES = frozenset(
    {
        "apk_inventory",
        "static_analysis",
        "manifest_analysis",
        "native_analysis",
        "ui_automation",
        "ipc_probe",
        "runtime_monitoring",
        "network_capture",
        "api_differential",
        "evidence_capture",
        "crash_triage",
        "state_differential",
        "webview_origin_trace",
        "dynamic_code_trace",
        "pending_intent_trace",
        "deserialization_trace",
        "archive_probe",
    }
)

# Capabilities that have a concrete Golem surface today. Keeping this separate
# from the schema vocabulary makes gap analysis honest as the atlas grows.
GOLEM_SUPPORTED_CAPABILITIES = frozenset(
    {
        "apk_inventory",
        "static_analysis",
        "manifest_analysis",
        "native_analysis",
        "ui_automation",
        "ipc_probe",
        "runtime_monitoring",
        "network_capture",
        "api_differential",
        "evidence_capture",
        "crash_triage",
        "webview_origin_trace",
    }
)


def _error(message: str, **context: object) -> GolemError:
    return GolemError("atlas_schema_invalid", message, context=dict(context))


def _object(value: object, fields: set[str], label: str) -> dict[str, Any]:
    if type(value) is not dict or any(type(key) is not str for key in value):
        raise _error(f"{label} must be an object")
    actual = set(value)
    if actual != fields:
        raise _error(
            f"{label} has unexpected fields",
            missing=sorted(fields - actual),
            extra=sorted(actual - fields),
        )
    return value


def _identifier(value: object, label: str) -> str:
    if type(value) is not str or _IDENTIFIER.fullmatch(value) is None:
        raise _error(f"{label} must be a bounded identifier")
    return value


def _text(value: object, label: str, maximum: int, *, minimum: int = 1) -> str:
    if type(value) is not str or "\x00" in value:
        raise _error(f"{label} must be text")
    encoded = value.encode("utf-8")
    if not minimum <= len(encoded) <= maximum or value.strip() != value:
        raise _error(f"{label} must contain {minimum} to {maximum} UTF-8 bytes")
    return value


def _enum(value: object, choices: frozenset[str], label: str) -> str:
    if value not in choices:
        raise _error(f"{label} is unsupported", allowed=sorted(choices))
    return value  # type: ignore[return-value]


def _strings(
    value: object,
    label: str,
    *,
    maximum: int,
    item_bytes: int = 512,
    minimum: int = 0,
) -> tuple[str, ...]:
    if type(value) is not list or not minimum <= len(value) <= maximum:
        raise _error(f"{label} must be a bounded array")
    parsed = tuple(
        _text(item, f"{label}[{index}]", item_bytes) for index, item in enumerate(value)
    )
    if len(parsed) != len(set(parsed)):
        raise _error(f"{label} cannot contain duplicates")
    return parsed


def _identifiers(
    value: object,
    label: str,
    *,
    choices: frozenset[str] | None = None,
    maximum: int = 32,
    minimum: int = 0,
) -> tuple[str, ...]:
    if type(value) is not list or not minimum <= len(value) <= maximum:
        raise _error(f"{label} must be a bounded array")
    parsed = tuple(
        _identifier(item, f"{label}[{index}]") for index, item in enumerate(value)
    )
    if len(parsed) != len(set(parsed)):
        raise _error(f"{label} cannot contain duplicates")
    if choices is not None and any(item not in choices for item in parsed):
        raise _error(f"{label} contains an unsupported value", allowed=sorted(choices))
    return parsed


def _sha256(value: object, label: str) -> str:
    if type(value) is not str or _SHA256.fullmatch(value) is None:
        raise _error(f"{label} must be a lowercase SHA-256 digest")
    return value


def _canonical(value: object) -> bytes:
    try:
        encoded = json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    except (TypeError, ValueError, RecursionError) as exc:
        raise _error("atlas document must be canonical JSON") from exc
    if len(encoded) > MAX_DOCUMENT_BYTES:
        raise GolemError("atlas_bounds_invalid", "atlas document exceeds 256 KiB")
    return encoded


def _decode(value: bytes | str | Mapping[str, Any]) -> Mapping[str, Any]:
    if isinstance(value, Mapping):
        return value
    raw = value.encode("utf-8") if isinstance(value, str) else value
    if type(raw) is not bytes or len(raw) > MAX_DOCUMENT_BYTES:
        raise GolemError("atlas_bounds_invalid", "atlas document exceeds 256 KiB")

    def reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
        output: dict[str, object] = {}
        for key, item in pairs:
            if key in output:
                raise _error("atlas JSON contains a duplicate field", field=key)
            output[key] = item
        return output

    try:
        decoded = json.loads(raw, object_pairs_hook=reject_duplicates)
    except GolemError:
        raise
    except (json.JSONDecodeError, UnicodeDecodeError, RecursionError) as exc:
        raise _error("atlas document is not valid JSON") from exc
    if type(decoded) is not dict:
        raise _error("atlas document root must be an object")
    return decoded


@dataclass(frozen=True, slots=True)
class PatternStage:
    id: str
    kind: str
    summary: str
    attacker_controlled: bool
    boundary: str | None
    static_signals: tuple[str, ...]
    runtime_probes: tuple[str, ...]

    @classmethod
    def from_dict(cls, value: object, index: int) -> "PatternStage":
        label = f"stages[{index}]"
        item = _object(
            value,
            {
                "id",
                "kind",
                "summary",
                "attacker_controlled",
                "boundary",
                "static_signals",
                "runtime_probes",
            },
            label,
        )
        if type(item["attacker_controlled"]) is not bool:
            raise _error(f"{label}.attacker_controlled must be a boolean")
        boundary = item["boundary"]
        if boundary is not None:
            boundary = _identifier(boundary, f"{label}.boundary")
        return cls(
            id=_identifier(item["id"], f"{label}.id"),
            kind=_enum(item["kind"], STAGE_KINDS, f"{label}.kind"),
            summary=_text(item["summary"], f"{label}.summary", 1000),
            attacker_controlled=item["attacker_controlled"],
            boundary=boundary,
            static_signals=_strings(
                item["static_signals"], f"{label}.static_signals", maximum=32
            ),
            runtime_probes=_strings(
                item["runtime_probes"], f"{label}.runtime_probes", maximum=32
            ),
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "id": self.id,
            "kind": self.kind,
            "summary": self.summary,
            "attacker_controlled": self.attacker_controlled,
            "boundary": self.boundary,
            "static_signals": list(self.static_signals),
            "runtime_probes": list(self.runtime_probes),
        }


@dataclass(frozen=True, slots=True)
class PatternSource:
    title: str
    url: str

    @classmethod
    def from_dict(cls, value: object, index: int) -> "PatternSource":
        label = f"sources[{index}]"
        item = _object(value, {"title", "url"}, label)
        url = _text(item["url"], f"{label}.url", 2048)
        parsed = urlsplit(url)
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
        ):
            raise _error(f"{label}.url must be an HTTPS source without credentials")
        return cls(_text(item["title"], f"{label}.title", 300), url)

    def to_dict(self) -> dict[str, str]:
        return {"title": self.title, "url": self.url}


@dataclass(frozen=True, slots=True)
class ExploitPattern:
    schema_version: int
    id: str
    revision: int
    title: str
    summary: str
    attacker_model: str
    surfaces: tuple[str, ...]
    preconditions: tuple[str, ...]
    stages: tuple[PatternStage, ...]
    impact_category: str
    impact_summary: str
    required_evidence: tuple[str, ...]
    controls: tuple[str, ...]
    mutants: tuple[str, ...]
    capabilities: tuple[str, ...]
    false_positive_guards: tuple[str, ...]
    sources: tuple[PatternSource, ...]

    @classmethod
    def from_dict(cls, value: object) -> "ExploitPattern":
        item = _object(
            value,
            {
                "schema_version",
                "id",
                "revision",
                "title",
                "summary",
                "attacker_model",
                "surfaces",
                "preconditions",
                "stages",
                "impact_category",
                "impact_summary",
                "required_evidence",
                "controls",
                "mutants",
                "capabilities",
                "false_positive_guards",
                "sources",
            },
            "pattern",
        )
        if type(item["schema_version"]) is not int or item["schema_version"] != 1:
            raise _error("pattern.schema_version must be 1")
        if type(item["revision"]) is not int or not 1 <= item["revision"] <= 1_000_000:
            raise _error("pattern.revision must be a positive integer")
        raw_stages = item["stages"]
        if type(raw_stages) is not list or not 2 <= len(raw_stages) <= 32:
            raise _error("pattern.stages must contain 2 to 32 stages")
        stages = tuple(
            PatternStage.from_dict(stage, index)
            for index, stage in enumerate(raw_stages)
        )
        if len({stage.id for stage in stages}) != len(stages):
            raise _error("pattern stage IDs must be unique")
        if stages[0].kind != "entry" or stages[-1].kind != "postcondition":
            raise _error(
                "pattern stages must begin with entry and end with postcondition"
            )
        if any(stage.kind == "entry" for stage in stages[1:]) or any(
            stage.kind == "postcondition" for stage in stages[:-1]
        ):
            raise _error(
                "pattern entry and postcondition stages may only appear at the boundaries"
            )
        if not any(stage.kind == "privileged_sink" for stage in stages):
            raise _error("pattern stages require a privileged_sink")
        raw_sources = item["sources"]
        if type(raw_sources) is not list or not 1 <= len(raw_sources) <= 16:
            raise _error("pattern.sources must contain 1 to 16 sources")
        result = cls(
            schema_version=1,
            id=_identifier(item["id"], "pattern.id"),
            revision=item["revision"],
            title=_text(item["title"], "pattern.title", 300),
            summary=_text(item["summary"], "pattern.summary", 2000),
            attacker_model=_enum(
                item["attacker_model"], ATTACKER_MODELS, "pattern.attacker_model"
            ),
            surfaces=_identifiers(
                item["surfaces"], "pattern.surfaces", choices=SURFACES, minimum=1
            ),
            preconditions=_strings(
                item["preconditions"], "pattern.preconditions", maximum=32
            ),
            stages=stages,
            impact_category=_enum(
                item["impact_category"], IMPACT_CATEGORIES, "pattern.impact_category"
            ),
            impact_summary=_text(
                item["impact_summary"], "pattern.impact_summary", 1500
            ),
            required_evidence=_identifiers(
                item["required_evidence"],
                "pattern.required_evidence",
                choices=EVIDENCE_KINDS,
                minimum=1,
            ),
            controls=_strings(
                item["controls"], "pattern.controls", maximum=32, minimum=1
            ),
            mutants=_strings(item["mutants"], "pattern.mutants", maximum=32),
            capabilities=_identifiers(
                item["capabilities"],
                "pattern.capabilities",
                choices=CAPABILITIES,
                minimum=1,
            ),
            false_positive_guards=_strings(
                item["false_positive_guards"],
                "pattern.false_positive_guards",
                maximum=32,
                minimum=1,
            ),
            sources=tuple(
                PatternSource.from_dict(source, index)
                for index, source in enumerate(raw_sources)
            ),
        )
        _canonical(result.to_dict())
        return result

    @classmethod
    def parse(cls, value: bytes | str | Mapping[str, Any]) -> "ExploitPattern":
        return cls.from_dict(_decode(value))

    @property
    def digest(self) -> str:
        return hashlib.sha256(_canonical(self.to_dict())).hexdigest()

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": 1,
            "id": self.id,
            "revision": self.revision,
            "title": self.title,
            "summary": self.summary,
            "attacker_model": self.attacker_model,
            "surfaces": list(self.surfaces),
            "preconditions": list(self.preconditions),
            "stages": [stage.to_dict() for stage in self.stages],
            "impact_category": self.impact_category,
            "impact_summary": self.impact_summary,
            "required_evidence": list(self.required_evidence),
            "controls": list(self.controls),
            "mutants": list(self.mutants),
            "capabilities": list(self.capabilities),
            "false_positive_guards": list(self.false_positive_guards),
            "sources": [source.to_dict() for source in self.sources],
        }

    def card(self) -> dict[str, object]:
        return {
            "id": self.id,
            "revision": self.revision,
            "digest": self.digest,
            "title": self.title,
            "summary": self.summary,
            "attacker_model": self.attacker_model,
            "surfaces": list(self.surfaces),
            "impact_category": self.impact_category,
            "capabilities": list(self.capabilities),
            "stage_count": len(self.stages),
        }


@dataclass(frozen=True, slots=True)
class ReproductionArtifact:
    id: str
    kind: str
    path: str
    sha256: str

    @classmethod
    def from_dict(cls, value: object, index: int) -> "ReproductionArtifact":
        label = f"artifacts[{index}]"
        item = _object(value, {"id", "kind", "path", "sha256"}, label)
        path = _text(item["path"], f"{label}.path", 512)
        portable = PurePosixPath(path)
        if (
            portable.is_absolute()
            or "\\" in path
            or ":" in path
            or any(part in {"", ".", ".."} for part in path.split("/"))
        ):
            raise _error(f"{label}.path must be a confined relative path")
        return cls(
            _identifier(item["id"], f"{label}.id"),
            _identifier(item["kind"], f"{label}.kind"),
            path,
            _sha256(item["sha256"], f"{label}.sha256"),
        )

    def to_dict(self) -> dict[str, str]:
        return {
            "id": self.id,
            "kind": self.kind,
            "path": self.path,
            "sha256": self.sha256,
        }


@dataclass(frozen=True, slots=True)
class ReproductionManifest:
    schema_version: int
    id: str
    finding_id: str
    pattern_ids: tuple[str, ...]
    target_package: str
    target_version: str
    target_artifact_sha256s: tuple[str, ...]
    scope_reference: str
    scope_sha256: str
    environment_summary: str
    preconditions: tuple[str, ...]
    experiment_ids: tuple[str, ...]
    control_experiment_ids: tuple[str, ...]
    reproduction_summary: str
    impact_summary: str
    limitations: tuple[str, ...]
    artifacts: tuple[ReproductionArtifact, ...]

    @classmethod
    def from_dict(cls, value: object) -> "ReproductionManifest":
        item = _object(
            value,
            {
                "schema_version",
                "id",
                "finding_id",
                "pattern_ids",
                "target_package",
                "target_version",
                "target_artifact_sha256s",
                "scope_reference",
                "scope_sha256",
                "environment_summary",
                "preconditions",
                "experiment_ids",
                "control_experiment_ids",
                "reproduction_summary",
                "impact_summary",
                "limitations",
                "artifacts",
            },
            "reproduction",
        )
        if type(item["schema_version"]) is not int or item["schema_version"] != 1:
            raise _error("reproduction.schema_version must be 1")
        package = item["target_package"]
        if type(package) is not str or _PACKAGE.fullmatch(package) is None:
            raise _error("reproduction.target_package is invalid")
        hashes = _strings(
            item["target_artifact_sha256s"],
            "reproduction.target_artifact_sha256s",
            maximum=32,
            item_bytes=64,
            minimum=1,
        )
        if any(_SHA256.fullmatch(item_hash) is None for item_hash in hashes):
            raise _error("reproduction target artifact digest is invalid")
        raw_artifacts = item["artifacts"]
        if type(raw_artifacts) is not list or not 1 <= len(raw_artifacts) <= 128:
            raise _error("reproduction.artifacts must contain 1 to 128 artifacts")
        artifacts = tuple(
            ReproductionArtifact.from_dict(artifact, index)
            for index, artifact in enumerate(raw_artifacts)
        )
        if len({artifact.id for artifact in artifacts}) != len(artifacts):
            raise _error("reproduction artifact IDs must be unique")
        if len({artifact.path for artifact in artifacts}) != len(artifacts):
            raise _error("reproduction artifact paths must be unique")
        experiment_ids = _identifiers(
            item["experiment_ids"],
            "reproduction.experiment_ids",
            maximum=128,
            minimum=1,
        )
        control_experiment_ids = _identifiers(
            item["control_experiment_ids"],
            "reproduction.control_experiment_ids",
            maximum=128,
            minimum=1,
        )
        if set(experiment_ids).intersection(control_experiment_ids):
            raise _error(
                "reproduction attack and control experiment IDs must be disjoint"
            )
        result = cls(
            schema_version=1,
            id=_identifier(item["id"], "reproduction.id"),
            finding_id=_identifier(item["finding_id"], "reproduction.finding_id"),
            pattern_ids=_identifiers(
                item["pattern_ids"],
                "reproduction.pattern_ids",
                maximum=32,
                minimum=1,
            ),
            target_package=package,
            target_version=_text(
                item["target_version"], "reproduction.target_version", 200
            ),
            target_artifact_sha256s=hashes,
            scope_reference=_text(
                item["scope_reference"], "reproduction.scope_reference", 1000
            ),
            scope_sha256=_sha256(item["scope_sha256"], "reproduction.scope_sha256"),
            environment_summary=_text(
                item["environment_summary"],
                "reproduction.environment_summary",
                2000,
            ),
            preconditions=_strings(
                item["preconditions"], "reproduction.preconditions", maximum=64
            ),
            experiment_ids=experiment_ids,
            control_experiment_ids=control_experiment_ids,
            reproduction_summary=_text(
                item["reproduction_summary"],
                "reproduction.reproduction_summary",
                8000,
            ),
            impact_summary=_text(
                item["impact_summary"], "reproduction.impact_summary", 4000
            ),
            limitations=_strings(
                item["limitations"], "reproduction.limitations", maximum=64
            ),
            artifacts=artifacts,
        )
        _canonical(result.to_dict())
        return result

    @classmethod
    def parse(cls, value: bytes | str | Mapping[str, Any]) -> "ReproductionManifest":
        return cls.from_dict(_decode(value))

    @property
    def digest(self) -> str:
        return hashlib.sha256(_canonical(self.to_dict())).hexdigest()

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": 1,
            "id": self.id,
            "finding_id": self.finding_id,
            "pattern_ids": list(self.pattern_ids),
            "target_package": self.target_package,
            "target_version": self.target_version,
            "target_artifact_sha256s": list(self.target_artifact_sha256s),
            "scope_reference": self.scope_reference,
            "scope_sha256": self.scope_sha256,
            "environment_summary": self.environment_summary,
            "preconditions": list(self.preconditions),
            "experiment_ids": list(self.experiment_ids),
            "control_experiment_ids": list(self.control_experiment_ids),
            "reproduction_summary": self.reproduction_summary,
            "impact_summary": self.impact_summary,
            "limitations": list(self.limitations),
            "artifacts": [artifact.to_dict() for artifact in self.artifacts],
        }


class ExploitAtlas:
    """Immutable, deterministic collection with bounded lexical retrieval."""

    def __init__(self, patterns: Iterable[ExploitPattern | Mapping[str, Any]]) -> None:
        parsed = tuple(
            (
                pattern
                if isinstance(pattern, ExploitPattern)
                else ExploitPattern.from_dict(pattern)
            )
            for pattern in patterns
        )
        if not 1 <= len(parsed) <= MAX_PATTERNS:
            raise GolemError(
                "atlas_bounds_invalid", "atlas must contain 1 to 2048 patterns"
            )
        by_id: dict[str, ExploitPattern] = {}
        for pattern in parsed:
            current = by_id.get(pattern.id)
            if current is not None:
                raise _error("atlas pattern IDs must be unique", pattern_id=pattern.id)
            by_id[pattern.id] = pattern
        self._patterns = dict(sorted(by_id.items()))

    def get(self, pattern_id: str) -> ExploitPattern:
        try:
            return self._patterns[_identifier(pattern_id, "pattern_id")]
        except KeyError as exc:
            raise GolemError(
                "atlas_pattern_not_found",
                "exploit pattern is not present in the atlas",
                context={"pattern_id": pattern_id},
            ) from exc

    def search(
        self,
        query: str = "",
        *,
        surfaces: Iterable[str] = (),
        attacker_model: str | None = None,
        limit: int = 8,
    ) -> dict[str, object]:
        if (
            type(query) is not str
            or len(query.encode("utf-8")) > 500
            or "\x00" in query
        ):
            raise _error("atlas search query is invalid")
        if type(limit) is not int or not 1 <= limit <= MAX_SEARCH_RESULTS:
            raise _error("atlas search limit must be between 1 and 20")
        surface_values = tuple(surfaces)
        if any(type(surface) is not str for surface in surface_values):
            raise _error("atlas search surfaces must be strings")
        surface_filter = tuple(sorted(set(surface_values)))
        if any(surface not in SURFACES for surface in surface_filter):
            raise _error("atlas search contains an unsupported surface")
        if attacker_model is not None and attacker_model not in ATTACKER_MODELS:
            raise _error("atlas search contains an unsupported attacker model")
        tokens = set(_TOKEN.findall(query.casefold()))
        ranked = []
        for pattern in self._patterns.values():
            if surface_filter and not set(surface_filter).issubset(pattern.surfaces):
                continue
            if attacker_model is not None and pattern.attacker_model != attacker_model:
                continue
            title_tokens = set(_TOKEN.findall(pattern.title.casefold()))
            body_tokens = set(
                _TOKEN.findall(
                    " ".join(
                        [
                            pattern.id,
                            pattern.summary,
                            pattern.impact_summary,
                            *pattern.surfaces,
                            *(stage.summary for stage in pattern.stages),
                        ]
                    ).casefold()
                )
            )
            if tokens and not tokens.intersection(body_tokens | title_tokens):
                continue
            score = 0
            if query.casefold() == pattern.id.casefold():
                score += 100
            score += 8 * len(tokens.intersection(title_tokens))
            score += 2 * len(tokens.intersection(body_tokens))
            score += 3 * len(surface_filter)
            ranked.append((-score, pattern.id, pattern))
        ranked.sort(key=lambda item: (item[0], item[1]))
        selected = [item[2] for item in ranked[:limit]]
        return {
            "query": query,
            "surface_filter": list(surface_filter),
            "attacker_model": attacker_model,
            "total_matches": len(ranked),
            "returned": len(selected),
            "patterns": [pattern.card() for pattern in selected],
            "verdict": None,
        }

    def gaps(
        self,
        supported_capabilities: Iterable[str],
        *,
        pattern_ids: Iterable[str] = (),
    ) -> dict[str, object]:
        supported_values = tuple(supported_capabilities)
        if any(type(capability) is not str for capability in supported_values):
            raise _error("gap analysis capabilities must be strings")
        supported = tuple(sorted(set(supported_values)))
        if any(capability not in CAPABILITIES for capability in supported):
            raise _error("gap analysis contains an unsupported capability")
        requested = tuple(pattern_ids)
        if any(type(pattern_id) is not str for pattern_id in requested):
            raise _error("gap analysis pattern IDs must be strings")
        patterns = (
            tuple(self.get(pattern_id) for pattern_id in requested)
            if requested
            else tuple(self._patterns.values())
        )
        rows = []
        missing_union = set()
        for pattern in patterns:
            missing = sorted(set(pattern.capabilities) - set(supported))
            missing_union.update(missing)
            rows.append(
                {
                    "pattern_id": pattern.id,
                    "required": list(pattern.capabilities),
                    "missing": missing,
                    "covered": not missing,
                }
            )
        return {
            "supported": list(supported),
            "patterns": rows,
            "missing_capabilities": sorted(missing_union),
            "verdict": None,
        }

    def summary(self) -> dict[str, object]:
        surface_counts = {surface: 0 for surface in sorted(SURFACES)}
        for pattern in self._patterns.values():
            for surface in pattern.surfaces:
                surface_counts[surface] += 1
        return {
            "schema_version": 1,
            "patterns": len(self._patterns),
            "surfaces": {key: value for key, value in surface_counts.items() if value},
            "pattern_ids": list(self._patterns),
            "verdict": None,
        }


def load_pattern_directory(directory: str | Path) -> tuple[ExploitPattern, ...]:
    """Load a bounded, non-recursive directory of strict pattern JSON files."""

    supplied = Path(directory).expanduser()
    if supplied.is_symlink():
        raise GolemError(
            "atlas_directory_invalid",
            "atlas directory must be a real directory, not a symlink",
        )
    root = supplied.resolve()
    if not root.is_dir():
        raise GolemError("atlas_directory_invalid", "atlas directory does not exist")
    entries = sorted(root.iterdir(), key=lambda item: item.name)
    if len(entries) > MAX_PATTERNS:
        raise GolemError(
            "atlas_bounds_invalid", "atlas directory contains too many entries"
        )
    patterns: list[ExploitPattern] = []
    for path in entries:
        if path.suffix != ".json":
            continue
        if path.is_symlink() or not path.is_file():
            raise GolemError(
                "atlas_document_invalid",
                "atlas documents must be regular non-symlink JSON files",
                context={"path": str(path)},
            )
        size = path.stat().st_size
        if size > MAX_DOCUMENT_BYTES:
            raise GolemError(
                "atlas_bounds_invalid",
                "atlas document exceeds 256 KiB",
                context={"path": str(path), "bytes": size},
            )
        patterns.append(ExploitPattern.parse(path.read_bytes()))
    if not patterns:
        raise GolemError(
            "atlas_directory_invalid", "atlas directory contains no pattern JSON files"
        )
    return tuple(patterns)
