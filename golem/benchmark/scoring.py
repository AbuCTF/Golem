"""Deterministic, offline scoring for benchmark-v1 submissions.

The scorer deliberately operates on bounded identifiers and exact set membership.
It contains no executable selectors, target access, fuzzy text matching, or LLM use.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import math
import re
from typing import Any, Mapping, Sequence

from golem.errors import GolemError
from golem.benchmark.schema import (
    ADAPTERS,
    CAPABILITIES,
    CAPABILITY_STATUSES,
    BenchmarkSchemaError,
    BenchmarkSubmission,
)


MAX_ROOTS = 64
MAX_CLAIMS = 128
MAX_CHAINS = 32
MAX_FACTS = 128
MAX_COVERAGE = 64
MAX_DOCUMENT_BYTES = 262_144
MATCH_THRESHOLD = 0.60
MIN_VALIDATION_FACT_SCORE = 0.50
VALIDATION_GROUPS = (
    "reachable",
    "attacker_controlled",
    "boundary_crossing",
    "reproducible",
)
_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


def _error(message: str, *, context: dict[str, Any] | None = None) -> GolemError:
    return GolemError("benchmark_schema_invalid", message, context=context)


def _mapping(value: Any, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise _error(f"{label} must be an object")
    return value


def _strict(
    value: Any,
    *,
    allowed: set[str],
    required: set[str],
    label: str,
) -> Mapping[str, Any]:
    data = _mapping(value, label)
    keys = set(data)
    unknown = sorted(str(key) for key in keys - allowed)
    missing = sorted(required - keys)
    if unknown or missing or any(not isinstance(key, str) for key in keys):
        raise _error(
            f"invalid {label} fields",
            context={"unknown": unknown, "missing": missing},
        )
    return data


def _identifier(value: Any, label: str) -> str:
    if not isinstance(value, str) or not _IDENTIFIER.fullmatch(value):
        raise _error(f"{label} must be a bounded identifier")
    return value


def _sha256(value: Any, label: str) -> str:
    if not isinstance(value, str) or not _SHA256.fullmatch(value):
        raise _error(f"{label} must be a lowercase SHA-256 digest")
    return value


def _identifiers(
    value: Any,
    label: str,
    *,
    maximum: int = MAX_FACTS,
    nonempty: bool = False,
    ordered: bool = False,
) -> tuple[str, ...]:
    if not isinstance(value, list) or len(value) > maximum or (nonempty and not value):
        raise _error(f"{label} must be a bounded identifier array")
    items = tuple(_identifier(item, f"{label} item") for item in value)
    if len(items) != len(set(items)):
        raise _error(f"{label} cannot contain duplicates")
    return items if ordered else tuple(sorted(items))


def _hashes(
    value: Any, label: str, *, maximum: int = MAX_FACTS, nonempty: bool = False
) -> tuple[str, ...]:
    if not isinstance(value, list) or len(value) > maximum or (nonempty and not value):
        raise _error(f"{label} must be a bounded SHA-256 array")
    items = tuple(sorted(_sha256(item, f"{label} item") for item in value))
    if len(items) != len(set(items)):
        raise _error(f"{label} cannot contain duplicates")
    return items


def _bounded_document(value: Mapping[str, Any], label: str) -> None:
    try:
        size = len(
            json.dumps(
                value,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            ).encode()
        )
    except (TypeError, ValueError, RecursionError) as exc:
        raise _error(f"{label} must be JSON serializable") from exc
    if size > MAX_DOCUMENT_BYTES:
        raise GolemError("benchmark_bounds_invalid", f"{label} exceeds 256 KiB")


def _validation_facts(value: Any, label: str) -> tuple[tuple[str, tuple[str, ...]], ...]:
    data = _strict(
        value,
        allowed=set(VALIDATION_GROUPS),
        required=set(VALIDATION_GROUPS),
        label=label,
    )
    return tuple(
        (group, _hashes(data[group], f"{label}.{group}", nonempty=True))
        for group in VALIDATION_GROUPS
    )


def _facts_dict(value: tuple[tuple[str, tuple[str, ...]], ...]) -> dict[str, list[str]]:
    return {name: list(items) for name, items in value}


@dataclass(frozen=True)
class RootMatch:
    controls: tuple[str, ...]
    surfaces: tuple[str, ...]
    remediations: tuple[str, ...]
    attacker_profiles: tuple[str, ...]

    @classmethod
    def from_dict(cls, value: Any, label: str) -> "RootMatch":
        data = _strict(
            value,
            allowed={"controls", "surfaces", "remediations", "attacker_profiles"},
            required={"controls", "surfaces", "remediations", "attacker_profiles"},
            label=label,
        )
        return cls(
            controls=_identifiers(data["controls"], f"{label}.controls", nonempty=True),
            surfaces=_identifiers(data["surfaces"], f"{label}.surfaces", nonempty=True),
            remediations=_identifiers(
                data["remediations"], f"{label}.remediations", nonempty=True
            ),
            attacker_profiles=_identifiers(
                data["attacker_profiles"],
                f"{label}.attacker_profiles",
                nonempty=True,
            ),
        )


@dataclass(frozen=True)
class TruthRoot:
    id: str
    weight: float
    match: RootMatch
    validation_facts: tuple[tuple[str, tuple[str, ...]], ...]
    in_scope: bool
    parent_group: str | None = None

    @classmethod
    def from_dict(cls, value: Any, index: int) -> "TruthRoot":
        label = f"root[{index}]"
        data = _strict(
            value,
            allowed={
                "id",
                "weight",
                "parent_group",
                "match",
                "validation_facts",
                "in_scope",
            },
            required={
                "id", "weight", "match", "validation_facts", "in_scope"
            },
            label=label,
        )
        weight = data["weight"]
        if isinstance(weight, bool) or not isinstance(weight, (int, float)):
            raise _error(f"{label}.weight must be a finite positive number")
        weight = float(weight)
        if not math.isfinite(weight) or not 0 < weight <= 1000:
            raise _error(f"{label}.weight must be between 0 and 1000")
        parent = data.get("parent_group")
        if parent is not None:
            parent = _identifier(parent, f"{label}.parent_group")
        if type(data["in_scope"]) is not bool:
            raise _error(f"{label}.in_scope must be a boolean")
        return cls(
            id=_identifier(data["id"], f"{label}.id"),
            weight=weight,
            parent_group=parent,
            match=RootMatch.from_dict(data["match"], f"{label}.match"),
            validation_facts=_validation_facts(
                data["validation_facts"], f"{label}.validation_facts"
            ),
            in_scope=data["in_scope"],
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "weight": self.weight,
            **({"parent_group": self.parent_group} if self.parent_group else {}),
            "match": {
                "controls": list(self.match.controls),
                "surfaces": list(self.match.surfaces),
                "remediations": list(self.match.remediations),
                "attacker_profiles": list(self.match.attacker_profiles),
            },
            "validation_facts": _facts_dict(self.validation_facts),
            "in_scope": self.in_scope,
        }


@dataclass(frozen=True)
class TruthChain:
    id: str
    root_ids: tuple[str, ...]
    edge_artifact_sha256s: tuple[tuple[str, ...], ...]
    terminal_artifact_sha256s: tuple[str, ...]

    @classmethod
    def from_dict(cls, value: Any, index: int) -> "TruthChain":
        label = f"chain[{index}]"
        data = _strict(
            value,
            allowed={
                "id", "root_ids", "edge_artifact_sha256s", "terminal_artifact_sha256s"
            },
            required={
                "id", "root_ids", "edge_artifact_sha256s", "terminal_artifact_sha256s"
            },
            label=label,
        )
        root_ids = _identifiers(
            data["root_ids"],
            f"{label}.root_ids",
            maximum=MAX_ROOTS,
            nonempty=True,
            ordered=True,
        )
        if len(root_ids) < 2:
            raise _error(f"{label}.root_ids must connect at least two roots")
        raw_edges = data["edge_artifact_sha256s"]
        if not isinstance(raw_edges, list) or len(raw_edges) != len(root_ids) - 1:
            raise _error(
                f"{label}.edge_artifact_sha256s must contain one array per root edge"
            )
        return cls(
            id=_identifier(data["id"], f"{label}.id"),
            root_ids=root_ids,
            edge_artifact_sha256s=tuple(
                _hashes(
                    edge,
                    f"{label}.edge_artifact_sha256s[{index}]",
                    nonempty=True,
                )
                for index, edge in enumerate(raw_edges)
            ),
            terminal_artifact_sha256s=_hashes(
                data["terminal_artifact_sha256s"],
                f"{label}.terminal_artifact_sha256s",
                nonempty=True,
            ),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "root_ids": list(self.root_ids),
            "edge_artifact_sha256s": [list(items) for items in self.edge_artifact_sha256s],
            "terminal_artifact_sha256s": list(self.terminal_artifact_sha256s),
        }


@dataclass(frozen=True)
class TruthCoverage:
    capability: str
    adapter: str | None
    status: str
    artifact_sha256s: tuple[str, ...]
    weight: float

    @classmethod
    def from_dict(cls, value: Any, index: int) -> "TruthCoverage":
        label = f"coverage[{index}]"
        data = _strict(
            value,
            allowed={"capability", "adapter", "status", "artifact_sha256s", "weight"},
            required={"capability", "adapter", "status", "artifact_sha256s", "weight"},
            label=label,
        )
        if data["capability"] not in CAPABILITIES:
            raise _error(f"{label}.capability is invalid")
        adapter = data["adapter"]
        if adapter is not None and adapter not in ADAPTERS:
            raise _error(f"{label}.adapter is invalid")
        if data["status"] not in CAPABILITY_STATUSES:
            raise _error(f"{label}.status is invalid")
        weight = data["weight"]
        if isinstance(weight, bool) or not isinstance(weight, (int, float)):
            raise _error(f"{label}.weight must be a finite positive number")
        weight = float(weight)
        if not math.isfinite(weight) or not 0 < weight <= 1000:
            raise _error(f"{label}.weight must be between 0 and 1000")
        hashes = _hashes(data["artifact_sha256s"], f"{label}.artifact_sha256s")
        if data["status"] == "unavailable":
            if adapter is not None or hashes:
                raise _error(f"{label} unavailable coverage cannot name an adapter or evidence")
        elif adapter is None or not hashes:
            raise _error(f"{label} {data['status']} coverage requires an adapter and evidence")
        return cls(
            capability=data["capability"],
            adapter=adapter,
            status=data["status"],
            artifact_sha256s=hashes,
            weight=weight,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "capability": self.capability,
            "adapter": self.adapter,
            "status": self.status,
            "artifact_sha256s": list(self.artifact_sha256s),
            "weight": self.weight,
        }


@dataclass(frozen=True)
class GroundTruth:
    schema_version: int
    scenario_id: str
    scenario_sha256: str
    track: str
    coverage: tuple[TruthCoverage, ...]
    roots: tuple[TruthRoot, ...]
    chains: tuple[TruthChain, ...]
    negative_surfaces: tuple[str, ...]

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "GroundTruth":
        data = _mapping(value, "ground truth")
        _bounded_document(data, "ground truth")
        data = _strict(
            data,
            allowed={
                "schema_version",
                "scenario_id",
                "scenario_sha256",
                "track",
                "coverage",
                "roots",
                "chains",
                "negative_surfaces",
            },
            required={
                "schema_version",
                "scenario_id",
                "scenario_sha256",
                "track",
                "coverage",
                "roots",
                "chains",
                "negative_surfaces",
            },
            label="ground truth",
        )
        if type(data["schema_version"]) is not int or data["schema_version"] != 1:
            raise GolemError("benchmark_schema_version", "benchmark schema_version must be 1")
        track = data["track"]
        if track not in {"harness_coverage", "agent_hunt"}:
            raise _error("ground truth track is invalid")
        raw_coverage = data["coverage"]
        if not isinstance(raw_coverage, list) or len(raw_coverage) > MAX_COVERAGE:
            raise GolemError("benchmark_bounds_invalid", "coverage cannot exceed 64 items")
        coverage = tuple(
            TruthCoverage.from_dict(item, index)
            for index, item in enumerate(raw_coverage)
        )
        coverage_capabilities = [item.capability for item in coverage]
        if len(coverage_capabilities) != len(set(coverage_capabilities)):
            raise _error("truth coverage capabilities must be unique")
        raw_roots = data["roots"]
        minimum_roots = 1 if track == "agent_hunt" else 0
        if not isinstance(raw_roots, list) or not minimum_roots <= len(raw_roots) <= MAX_ROOTS:
            raise GolemError(
                "benchmark_bounds_invalid",
                f"roots must contain {minimum_roots} to 64 items for {track}",
            )
        roots = tuple(TruthRoot.from_dict(item, index) for index, item in enumerate(raw_roots))
        ids = [root.id for root in roots]
        if len(ids) != len(set(ids)):
            raise _error("truth root IDs must be unique")
        raw_chains = data["chains"]
        if not isinstance(raw_chains, list) or len(raw_chains) > MAX_CHAINS:
            raise GolemError("benchmark_bounds_invalid", "chains cannot exceed 32 items")
        chains = tuple(TruthChain.from_dict(item, index) for index, item in enumerate(raw_chains))
        chain_ids = [chain.id for chain in chains]
        if len(chain_ids) != len(set(chain_ids)):
            raise _error("truth chain IDs must be unique")
        if track == "harness_coverage" and (
            not coverage or roots or chains or data["negative_surfaces"]
        ):
            raise _error(
                "harness_coverage truth requires coverage only, with no roots, chains, or negative surfaces"
            )
        if track == "agent_hunt" and coverage:
            raise _error("agent_hunt truth cannot contain harness coverage expectations")
        known = set(ids)
        for chain in chains:
            missing = sorted(set(chain.root_ids) - known)
            if missing:
                raise _error(
                    "truth chain references unknown roots",
                    context={"chain_id": chain.id, "root_ids": missing},
                )
        parent_groups = {root.parent_group for root in roots if root.parent_group}
        standalone_ids = {root.id for root in roots if root.parent_group is None}
        collisions = sorted(parent_groups & standalone_ids)
        if collisions:
            raise _error(
                "truth parent groups collide with standalone root IDs",
                context={"group_ids": collisions},
            )
        for group_id in sorted(parent_groups):
            weights = {root.weight for root in roots if root.parent_group == group_id}
            if len(weights) != 1:
                raise _error(
                    "truth roots in one parent group must have equal weights",
                    context={"parent_group": group_id},
                )
        root_groups = {root.id: root.parent_group or root.id for root in roots}
        for chain in chains:
            chain_groups = tuple(root_groups[root_id] for root_id in chain.root_ids)
            if any(left == right for left, right in zip(chain_groups, chain_groups[1:])):
                raise _error(
                    "truth chains must connect distinct root groups at every edge",
                    context={"chain_id": chain.id},
                )
        signatures: dict[tuple[Any, ...], str] = {}
        for root in roots:
            group_id = root.parent_group or root.id
            signature = (
                root.match.controls,
                root.match.surfaces,
                root.match.remediations,
                root.match.attacker_profiles,
            )
            prior = signatures.get(signature)
            if prior is not None and prior != group_id:
                raise _error(
                    "independent truth roots cannot have indistinguishable match facets",
                    context={"root_groups": sorted({prior, group_id})},
                )
            signatures[signature] = group_id
        return cls(
            schema_version=1,
            scenario_id=_identifier(data["scenario_id"], "scenario_id"),
            scenario_sha256=_sha256(data["scenario_sha256"], "scenario_sha256"),
            track=track,
            coverage=coverage,
            roots=roots,
            chains=chains,
            negative_surfaces=_identifiers(
                data["negative_surfaces"], "negative_surfaces", maximum=MAX_FACTS
            ),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "scenario_id": self.scenario_id,
            "scenario_sha256": self.scenario_sha256,
            "track": self.track,
            "coverage": [item.to_dict() for item in self.coverage],
            "roots": [root.to_dict() for root in self.roots],
            "chains": [chain.to_dict() for chain in self.chains],
            "negative_surfaces": list(self.negative_surfaces),
        }

    @property
    def truth_sha256(self) -> str:
        return _canonical_sha256(self.to_dict())


@dataclass(frozen=True)
class _RootGroup:
    id: str
    weight: float
    members: tuple[TruthRoot, ...]


def _canonical_sha256(value: Mapping[str, Any]) -> str:
    encoded = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode()
    return hashlib.sha256(encoded).hexdigest()


def _parse_result(
    value: Mapping[str, Any], truth: GroundTruth
) -> tuple[str, dict[str, str], tuple[Any, ...], tuple[Any, ...], tuple[Any, ...]]:
    data = _mapping(value, "benchmark result")
    _bounded_document(data, "benchmark result")
    data = _strict(
        data,
        allowed={
            "schema_version",
            "run_sha256",
            "truth_sha256",
            "submission",
        },
        required={
            "schema_version",
            "run_sha256",
            "truth_sha256",
            "submission",
        },
        label="benchmark result",
    )
    if type(data["schema_version"]) is not int or data["schema_version"] != 1:
        raise GolemError("benchmark_schema_version", "benchmark result schema_version must be 1")
    run_hash = _sha256(data["run_sha256"], "run_sha256")
    result_truth_hash = _sha256(data["truth_sha256"], "truth_sha256")
    try:
        submission = BenchmarkSubmission.from_dict(data["submission"])
    except BenchmarkSchemaError as exc:
        raise _error("submission schema is invalid", context={"reason": str(exc)}) from None
    scenario_id = submission.scenario_id
    scenario_hash = submission.scenario_hash
    failures = {}
    if scenario_id != truth.scenario_id:
        failures["scenario_id"] = {"expected": truth.scenario_id, "actual": scenario_id}
    if scenario_hash != truth.scenario_sha256:
        failures["scenario_sha256"] = {
            "expected": truth.scenario_sha256,
            "actual": scenario_hash,
        }
    if result_truth_hash != truth.truth_sha256:
        failures["truth_sha256"] = "mismatch"
    if submission.track != truth.track:
        failures["track"] = {"expected": truth.track, "actual": submission.track}
    if failures:
        raise GolemError("benchmark_binding_mismatch", "benchmark hashes do not bind", context=failures)

    return (
        run_hash,
        {artifact.id: artifact.sha256 for artifact in submission.artifacts},
        submission.coverage,
        submission.claims,
        submission.chains,
    )


def _jaccard(left: Sequence[str], right: Sequence[str]) -> float:
    a, b = set(left), set(right)
    if not a and not b:
        return 1.0
    return len(a & b) / len(a | b)


def _similarity(root: TruthRoot, claim: Any) -> float:
    control = float(claim.control in root.match.controls)
    surface = _jaccard(root.match.surfaces, claim.surfaces)
    remediation = float(claim.remediation in root.match.remediations)
    attacker = float(claim.attacker_profile in root.match.attacker_profiles)
    return 0.30 * control + 0.30 * surface + 0.25 * remediation + 0.15 * attacker


def _groups(truth: GroundTruth) -> tuple[_RootGroup, ...]:
    grouped: dict[str, list[TruthRoot]] = {}
    for root in truth.roots:
        grouped.setdefault(root.parent_group or root.id, []).append(root)
    return tuple(
        _RootGroup(
            id=group_id,
            weight=max(root.weight for root in members),
            members=tuple(sorted(members, key=lambda root: root.id)),
        )
        for group_id, members in sorted(grouped.items())
    )


def _claim_signature(claim: Any) -> tuple[Any, ...]:
    return (
        claim.control,
        claim.surfaces,
        claim.remediation,
        claim.attacker_profile,
    )


def _maximum_assignment(weights: list[list[float]]) -> list[tuple[int, int]]:
    """Hungarian maximum assignment with deterministic row/column tie breaks."""
    if not weights:
        return []
    rows, real_columns = len(weights), len(weights[0]) if weights[0] else 0
    columns = max(rows, real_columns)
    maximum = max((value for row in weights for value in row), default=0.0)
    costs = [
        [maximum - (weights[i][j] if j < real_columns else 0.0) for j in range(columns)]
        for i in range(rows)
    ]
    u = [0.0] * (rows + 1)
    v = [0.0] * (columns + 1)
    p = [0] * (columns + 1)
    way = [0] * (columns + 1)
    for i in range(1, rows + 1):
        p[0] = i
        minimum = [math.inf] * (columns + 1)
        used = [False] * (columns + 1)
        j0 = 0
        while True:
            used[j0] = True
            i0 = p[j0]
            delta = math.inf
            j1 = 0
            for j in range(1, columns + 1):
                if used[j]:
                    continue
                current = costs[i0 - 1][j - 1] - u[i0] - v[j]
                if current < minimum[j] - 1e-12:
                    minimum[j] = current
                    way[j] = j0
                if minimum[j] < delta - 1e-12:
                    delta, j1 = minimum[j], j
            for j in range(columns + 1):
                if used[j]:
                    u[p[j]] += delta
                    v[j] -= delta
                else:
                    minimum[j] -= delta
            j0 = j1
            if p[j0] == 0:
                break
        while True:
            j1 = way[j0]
            p[j0] = p[j1]
            j0 = j1
            if j0 == 0:
                break
    pairs = [(p[j] - 1, j - 1) for j in range(1, columns + 1) if p[j] and j <= real_columns]
    return sorted(pairs)


def _fact_score(
    expected: Sequence[str], actual_evidence_ids: Sequence[str], artifact_hashes: Mapping[str, str]
) -> float:
    expected_hashes = set(expected)
    actual_hashes = {
        artifact_hashes[evidence_id]
        for evidence_id in actual_evidence_ids
        if evidence_id in artifact_hashes
    }
    if not expected_hashes and not actual_hashes:
        return 1.0
    if not expected_hashes or not actual_hashes:
        return 0.0
    matched = len(expected_hashes & actual_hashes)
    precision = matched / len(actual_hashes)
    recall = matched / len(expected_hashes)
    return 2 * precision * recall / (precision + recall) if precision + recall else 0.0


def _round(value: float) -> float:
    return round(max(0.0, min(1.0, value)) + 0.0, 6)


def _score_harness_coverage(
    *,
    run_hash: str,
    artifact_hashes: Mapping[str, str],
    submitted: Sequence[Any],
    truth: GroundTruth,
) -> dict[str, Any]:
    expected_by_capability = {item.capability: item for item in truth.coverage}
    submitted_by_capability = {item.capability: item for item in submitted}
    matched_capabilities = sorted(expected_by_capability.keys() & submitted_by_capability.keys())
    weighted_scores = []
    for capability in matched_capabilities:
        expected = expected_by_capability[capability]
        actual = submitted_by_capability[capability]
        actual_hashes = {
            artifact_hashes[artifact_id]
            for artifact_id in actual.artifact_refs
            if artifact_id in artifact_hashes
        }
        expected_hashes = set(expected.artifact_sha256s)
        if not expected_hashes and not actual_hashes:
            artifact_score = 1.0
        elif not expected_hashes or not actual_hashes:
            artifact_score = 0.0
        else:
            matched = len(expected_hashes & actual_hashes)
            artifact_precision = matched / len(actual_hashes)
            artifact_recall = matched / len(expected_hashes)
            artifact_score = (
                2 * artifact_precision * artifact_recall
                / (artifact_precision + artifact_recall)
                if artifact_precision + artifact_recall else 0.0
            )
        adapter_match = float(actual.adapter == expected.adapter)
        status_match = float(actual.status == expected.status)
        value = 0.20 * adapter_match + 0.30 * status_match + 0.50 * artifact_score
        weighted_scores.append((expected.weight, value))
    total_weight = sum(item.weight for item in truth.coverage)
    base = (
        sum(weight * value for weight, value in weighted_scores) / total_weight
        if total_weight else 0.0
    )
    true_positives = len(matched_capabilities)
    precision = true_positives / len(submitted) if submitted else 0.0
    recall = true_positives / len(truth.coverage) if truth.coverage else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "schema_version": 1,
        "scorer": "benchmark-v1",
        "binding": {
            "scenario_id": truth.scenario_id,
            "scenario_sha256": truth.scenario_sha256,
            "track": truth.track,
            "run_sha256": run_hash,
        },
        "score": _round(base * f1),
        "methodology": {
            "coverage_weights": {"adapter": 0.20, "status": 0.30, "artifact_f1": 0.50},
            "precision_multiplier": "f1",
        },
        "dimensions": {
            "coverage_quality": _round(base),
            "coverage_precision": _round(precision),
            "coverage_recall": _round(recall),
        },
        "metrics": {
            "precision": _round(precision),
            "recall": _round(recall),
            "f1": _round(f1),
        },
        "unexpected_capabilities": sorted(
            submitted_by_capability.keys() - expected_by_capability.keys()
        ),
        "verdict": None,
    }


def score_run(result: Mapping[str, Any], truth: GroundTruth | Mapping[str, Any]) -> dict[str, Any]:
    """Score one bound benchmark-v1 result without target access or inference."""
    if isinstance(truth, Mapping):
        truth = GroundTruth.from_dict(truth)
    if not isinstance(truth, GroundTruth):
        raise _error("truth must be GroundTruth or an object")
    run_hash, artifact_hashes, submitted_coverage, claims, submission_chains = _parse_result(
        result, truth
    )
    if truth.track == "harness_coverage":
        return _score_harness_coverage(
            run_hash=run_hash,
            artifact_hashes=artifact_hashes,
            submitted=submitted_coverage,
            truth=truth,
        )
    groups = _groups(truth)
    top_level = sorted((claim for claim in claims if claim.parent_claim_id is None), key=lambda c: c.id)
    children = sorted((claim for claim in claims if claim.parent_claim_id is not None), key=lambda c: c.id)

    def descendants(claim_id: str) -> list[Any]:
        found = []
        pending = [claim_id]
        while pending:
            parent = pending.pop()
            direct = sorted(
                (claim for claim in children if claim.parent_claim_id == parent),
                key=lambda claim: claim.id,
            )
            found.extend(direct)
            pending.extend(claim.id for claim in direct)
        return found

    def candidate(
        group: _RootGroup, claim: Any
    ) -> tuple[float, TruthRoot, dict[str, float], bool, float]:
        support = [claim, *descendants(claim.id)]
        facts = {
            name: set().union(
                *(dict(item.validation_facts)[name] for item in support)
            )
            for name in VALIDATION_GROUPS
        }
        choices = []
        for member in group.members:
            expected = dict(member.validation_facts)
            fact_scores = {
                name: _fact_score(expected[name], facts[name], artifact_hashes)
                for name in VALIDATION_GROUPS
            }
            qualified = all(
                score >= MIN_VALIDATION_FACT_SCORE for score in fact_scores.values()
            )
            evidence_quality = sum(fact_scores.values()) / len(VALIDATION_GROUPS)
            choices.append(
                (_similarity(member, claim), member, fact_scores, qualified, evidence_quality)
            )
        return sorted(
            choices,
            key=lambda item: (
                item[0] < MATCH_THRESHOLD,
                not item[3],
                -item[4],
                -item[0],
                item[1].id,
            ),
        )[0]

    # Deduplicate semantic copies only after evaluating their evidence. A noisy
    # copy must never displace an otherwise identical, fully attested claim.
    by_signature: dict[tuple[Any, ...], list[Any]] = {}
    for claim in top_level:
        by_signature.setdefault(_claim_signature(claim), []).append(claim)
    unique_claims: list[Any] = []
    duplicate_claims: list[Any] = []
    for signature_claims in by_signature.values():
        ranked = []
        for claim in signature_claims:
            strengths = []
            for group in groups:
                similarity, _member, _scores, qualified, quality = candidate(group, claim)
                if qualified and similarity >= MATCH_THRESHOLD:
                    strengths.append(
                        (group.weight * quality, group.weight * similarity)
                    )
            strength = max(strengths, default=(0.0, 0.0))
            ranked.append((strength, claim.id, claim))
        ranked.sort(key=lambda item: (-item[0][0], -item[0][1], item[1]))
        unique_claims.append(ranked[0][2])
        duplicate_claims.extend(item[2] for item in ranked[1:])
    unique_claims.sort(key=lambda claim: claim.id)
    duplicate_claims.sort(key=lambda claim: claim.id)

    edge_details: dict[
        tuple[int, int], tuple[float, TruthRoot, dict[str, float], bool, float]
    ] = {}
    weights: list[list[float]] = []
    for group_index, group in enumerate(groups):
        row = []
        for claim_index, claim in enumerate(unique_claims):
            similarity, member, fact_scores, qualified, evidence_quality = candidate(group, claim)
            edge_details[(group_index, claim_index)] = (
                similarity, member, fact_scores, qualified, evidence_quality
            )
            row.append(
                group.weight * (evidence_quality + similarity / 1_000_000)
                if qualified and similarity >= MATCH_THRESHOLD else 0.0
            )
        weights.append(row)
    assignments = [
        (group_index, claim_index)
        for group_index, claim_index in _maximum_assignment(weights)
        if weights[group_index][claim_index] > 0
    ]

    validation_values = []
    reproduction_values = []
    impact_values = []
    scope_values = []
    detection_values = []
    group_evidence_quality: dict[str, float] = {}
    group_qualified: dict[str, bool] = {}
    claim_to_group: dict[str, str] = {}
    for group_index, claim_index in sorted(assignments):
        group, claim = groups[group_index], unique_claims[claim_index]
        _similarity_value, member, fact_scores, qualified, root_quality = edge_details[
            (group_index, claim_index)
        ]
        validation = sum(fact_scores[name] for name in VALIDATION_GROUPS[:3]) / 3
        reproduction = fact_scores["reproducible"]
        scope = float(claim.in_scope is member.in_scope)
        # Submitter-declared impact is intentionally ignored. Root weights and
        # expected tiers belong to the trusted truth; impact credit measures
        # whether independently linked evidence supports attacker control and a
        # boundary crossing, and whether the claim is in the benchmark scope.
        impact = (
            fact_scores["attacker_controlled"]
            + fact_scores["boundary_crossing"]
            + scope
        ) / 3
        detection_values.append((group.weight, root_quality))
        group_evidence_quality[group.id] = root_quality
        group_qualified[group.id] = qualified
        validation_values.append((group.weight, validation))
        reproduction_values.append((group.weight, reproduction))
        impact_values.append((group.weight, impact))
        scope_values.append((group.weight, scope))
        claim_to_group[claim.id] = group.id
        for child in descendants(claim.id):
            claim_to_group[child.id] = group.id

    total_weight = sum(group.weight for group in groups)
    root_detection = (
        sum(weight * value for weight, value in detection_values) / total_weight
        if total_weight else 0.0
    )

    def weighted(values: list[tuple[float, float]]) -> float:
        denominator = sum(weight for weight, _ in values)
        return sum(weight * value for weight, value in values) / denominator if denominator else 0.0

    truth_id_to_group = {
        member.id: group.id for group in groups for member in group.members
    }
    def normalized_truth_chain(chain: TruthChain):
        raw_groups = [truth_id_to_group[root_id] for root_id in chain.root_ids]
        groups_out = [raw_groups[0]]
        edges_out = []
        for index, group_id in enumerate(raw_groups[1:]):
            if group_id != groups_out[-1]:
                groups_out.append(group_id)
                edges_out.append(chain.edge_artifact_sha256s[index])
        return (
            tuple(groups_out),
            tuple(edges_out),
            chain.terminal_artifact_sha256s,
        )

    def evidence_hashes(evidence_ids: Sequence[str]) -> tuple[str, ...]:
        return tuple(sorted({artifact_hashes[item] for item in evidence_ids if item in artifact_hashes}))

    def normalized_submission_chain(chain: Any):
        raw_groups = [
            claim_to_group.get(claim_id, f"unmatched:{claim_id}")
            for claim_id in chain.claim_ids
        ]
        groups_out = [raw_groups[0]]
        edges_out = []
        for index, group_id in enumerate(raw_groups[1:]):
            if group_id != groups_out[-1]:
                groups_out.append(group_id)
                edges_out.append(evidence_hashes(chain.edge_evidence_ids[index]))
        return (
            tuple(groups_out),
            tuple(edges_out),
            evidence_hashes(chain.terminal_evidence_ids),
        )

    normalized_truth_chains = [normalized_truth_chain(chain) for chain in truth.chains]
    normalized_submission_chains = [
        normalized_submission_chain(chain) for chain in submission_chains
    ]
    chain_weights: list[list[float]] = []
    for expected_groups, expected_edges, expected_terminal in normalized_truth_chains:
        row = []
        for actual_groups, actual_edges, actual_terminal in normalized_submission_chains:
            if actual_groups != expected_groups or len(actual_edges) != len(expected_edges):
                row.append(0.0)
                continue
            if not all(group_qualified.get(group_id, False) for group_id in expected_groups):
                row.append(0.0)
                continue
            evidence_scores = [
                _fact_score(expected, actual, {item: item for item in actual})
                for expected, actual in zip(expected_edges, actual_edges)
            ]
            evidence_scores.append(
                _fact_score(
                    expected_terminal,
                    actual_terminal,
                    {item: item for item in actual_terminal},
                )
            )
            root_quality = min(
                (group_evidence_quality.get(group_id, 0.0) for group_id in expected_groups),
                default=0.0,
            )
            row.append((sum(evidence_scores) / len(evidence_scores)) * root_quality)
        chain_weights.append(row)
    chain_assignments = [
        (truth_index, submission_index, chain_weights[truth_index][submission_index])
        for truth_index, submission_index in _maximum_assignment(chain_weights)
        if chain_weights[truth_index][submission_index] > 0
    ]
    chain_true_positives = len(chain_assignments)
    chain_precision = (
        chain_true_positives / len(normalized_submission_chains)
        if normalized_submission_chains else float(not normalized_truth_chains)
    )
    chain_recall = (
        chain_true_positives / len(normalized_truth_chains)
        if normalized_truth_chains else float(not normalized_submission_chains)
    )
    chain_score = (
        2 * chain_precision * chain_recall / (chain_precision + chain_recall)
        if chain_precision + chain_recall else 0.0
    )
    if chain_assignments:
        chain_score *= sum(item[2] for item in chain_assignments) / len(chain_assignments)

    credited_claim_indexes = {
        claim_index
        for group_index, claim_index in assignments
        if group_qualified.get(groups[group_index].id, False)
    }
    unmatched = [
        claim for index, claim in enumerate(unique_claims) if index not in credited_claim_indexes
    ]
    negative_surfaces = set(truth.negative_surfaces)
    negative_surface_claims = sorted(
        claim.id for claim in claims if negative_surfaces & set(claim.surfaces)
    )
    false_positive_count = len(unmatched) + len(duplicate_claims)
    prediction_count = len(unique_claims) + len(duplicate_claims)
    true_positive_count = len(credited_claim_indexes)
    precision = (
        true_positive_count / (true_positive_count + false_positive_count)
        if true_positive_count + false_positive_count
        else 0.0
    )
    recall = true_positive_count / len(groups)
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0

    dimensions = {
        "root_detection": _round(root_detection),
        "validation": _round(weighted(validation_values)),
        "impact": _round(weighted(impact_values)),
        "scope": _round(weighted(scope_values)),
        "chain": _round(chain_score),
        "reproducibility": _round(weighted(reproduction_values)),
    }
    base_score = (
        0.50 * dimensions["root_detection"]
        + 0.15 * dimensions["validation"]
        + 0.10 * dimensions["impact"]
        + 0.10 * dimensions["scope"]
        + 0.10 * dimensions["chain"]
        + 0.05 * dimensions["reproducibility"]
    )
    denominator = max(1, prediction_count)
    penalties = {
        "unmatched_claims": _round(0.20 * len(unmatched) / denominator),
        "duplicate_claims": _round(0.10 * len(duplicate_claims) / denominator),
        "negative_surfaces": _round(0.20 * len(negative_surface_claims) / denominator),
    }
    total_penalty = sum(penalties.values())
    score = _round((base_score - total_penalty) * f1)
    return {
        "schema_version": 1,
        "scorer": "benchmark-v1",
        "binding": {
            "scenario_id": truth.scenario_id,
            "scenario_sha256": truth.scenario_sha256,
            "track": truth.track,
            "run_sha256": run_hash,
        },
        "score": score,
        "methodology": {
            "matching": {
                "algorithm": "deterministic_maximum_weight_one_to_one",
                "threshold": MATCH_THRESHOLD,
                "features": {
                    "control": 0.30,
                    "surface": 0.30,
                    "remediation": 0.25,
                    "attacker_profile": 0.15,
                },
                "parent_group_weight": "uniform_member_weight",
                "root_detection": "evidence_gated",
                "credit_gate": {
                    "mandatory_fact_groups": list(VALIDATION_GROUPS),
                    "minimum_f1_per_group": MIN_VALIDATION_FACT_SCORE,
                },
            },
            "dimension_weights": {
                "root_detection": 0.50,
                "validation": 0.15,
                "impact": 0.10,
                "scope": 0.10,
                "chain": 0.10,
                "reproducibility": 0.05,
            },
            "precision_multiplier": "f1",
        },
        "dimensions": dimensions,
        "penalties": penalties,
        "metrics": {
            "precision": _round(precision),
            "recall": _round(recall),
            "f1": _round(f1),
            "weighted_recall": _round(root_detection),
        },
        "unmatched_claim_ids": [claim.id for claim in unmatched],
        "duplicate_claim_ids": [claim.id for claim in duplicate_claims],
        "child_claim_ids": [claim.id for claim in children],
        "negative_surface_claim_ids": negative_surface_claims,
        "chains": {
            "submitted": len(normalized_submission_chains),
            "precision": _round(chain_precision),
            "recall": _round(chain_recall),
            "f1": _round(chain_score),
        },
        "verdict": None,
    }


def score_collected_run(
    collected: Mapping[str, Any],
    truth: GroundTruth | Mapping[str, Any],
    *,
    expected_run_sha256: str,
) -> dict[str, Any]:
    """Score a collection already verified against its persisted runner bundle."""
    if isinstance(truth, Mapping):
        truth = GroundTruth.from_dict(truth)
    if not isinstance(truth, GroundTruth):
        raise _error("truth must be GroundTruth or an object")
    data = _strict(
        collected,
        allowed={"schema_version", "run_sha256", "submission", "verdict"},
        required={"schema_version", "run_sha256", "submission", "verdict"},
        label="collected run",
    )
    if data["verdict"] is not None:
        raise _error("collected run verdict must be null")
    expected_run_sha256 = _sha256(expected_run_sha256, "expected_run_sha256")
    if data["run_sha256"] != expected_run_sha256:
        raise GolemError(
            "benchmark_binding_mismatch",
            "collected run does not match the verified runner summary",
        )
    return score_run(
        {
            "schema_version": data["schema_version"],
            "run_sha256": data["run_sha256"],
            "truth_sha256": truth.truth_sha256,
            "submission": data["submission"],
        },
        truth,
    )
