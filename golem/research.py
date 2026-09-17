"""Typed research graph for evidence-backed Android security conclusions."""

from __future__ import annotations

import hashlib
import json
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import ClassVar

from golem import config
from golem.errors import GolemError
from golem.locking import file_lock
from golem.names import validate_session_name


@dataclass
class ResearchNode:
    id: str
    kind: str
    title: str
    description: str
    status: str
    created_at: float
    updated_at: float
    evidence_ids: list[str] = field(default_factory=list)
    attributes: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ResearchEdge:
    id: str
    source: str
    relation: str
    target: str
    created_at: float
    evidence_ids: list[str] = field(default_factory=list)
    attributes: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


class ResearchGraph:
    """Persistent graph with guarded hypothesis-to-finding promotion."""

    NODE_KINDS: ClassVar[set[str]] = {
        "artifact",
        "entry_point",
        "observation",
        "hypothesis",
        "experiment",
        "primitive",
        "impact",
        "finding",
        "remediation",
    }
    RELATIONS: ClassVar[set[str]] = {
        "contains",
        "exposes",
        "accepts_input",
        "observed_at",
        "supports",
        "tests",
        "reaches",
        "crosses_boundary",
        "enables",
        "causes",
        "derived_from",
        "parent_of",
        "mitigated_by",
    }
    REQUIRED_ASSERTIONS: ClassVar[tuple[str, ...]] = (
        "reachable",
        "attacker_controlled",
        "boundary_crossing",
        "reproducible",
    )

    def __init__(
        self,
        session_name: str,
        *,
        base_dir: Path | None = None,
        evidence_store=None,
        experiment_store=None,
    ):
        self.session_name = validate_session_name(session_name)
        self._dir = (base_dir or config.ARTIFACTS_DIR) / session_name / "research"
        self._dir.mkdir(parents=True, exist_ok=True)
        self._index = self._dir / "graph.json"
        self._lock = self._dir / "graph.lock"
        self._nodes: dict[str, ResearchNode] = {}
        self._edges: dict[str, ResearchEdge] = {}
        self._evidence_store = evidence_store
        self._experiment_store = experiment_store
        self._load()

    def add_node(
        self,
        kind: str,
        title: str,
        *,
        description: str = "",
        evidence_ids: list[str] | None = None,
        attributes: dict | None = None,
    ) -> ResearchNode:
        self._check_kind(kind)
        if not title.strip():
            raise GolemError("research_node_invalid", "node title cannot be empty")
        evidence = self._check_evidence(evidence_ids or [])
        with file_lock(self._lock):
            self._load()
            node = self._make_node(
                kind,
                title,
                description=description,
                evidence_ids=evidence,
                attributes=attributes,
            )
            self._save()
            return node

    def link(
        self,
        source: str,
        relation: str,
        target: str,
        *,
        evidence_ids: list[str] | None = None,
        attributes: dict | None = None,
    ) -> ResearchEdge:
        if relation not in self.RELATIONS:
            raise GolemError(
                "research_relation_invalid",
                f"unsupported research relation: {relation}",
                hints=[f"Use one of: {', '.join(sorted(self.RELATIONS))}."],
            )
        evidence = self._check_evidence(evidence_ids or [])
        with file_lock(self._lock):
            self._load()
            self._get_memory(source)
            self._get_memory(target)
            edge = self._make_edge(
                source,
                relation,
                target,
                evidence_ids=evidence,
                attributes=attributes,
            )
            self._save()
            return edge

    def validate_primitive(
        self,
        hypothesis_id: str,
        *,
        assertions: dict[str, bool],
        evidence_ids: list[str],
        experiment_ids: list[str],
        title: str | None = None,
    ) -> ResearchNode:
        missing = [key for key in self.REQUIRED_ASSERTIONS if assertions.get(key) is not True]
        if missing:
            raise GolemError(
                "research_assertions_incomplete",
                "a primitive requires every validation assertion to be true",
                context={"missing_or_false": missing},
            )
        evidence = self._check_evidence(evidence_ids)
        if not evidence:
            raise GolemError(
                "research_evidence_required",
                "a validated primitive requires at least one evidence item",
            )
        if not experiment_ids:
            raise GolemError(
                "research_experiment_required",
                "a validated primitive requires at least one proven experiment",
            )
        if self._experiment_store is not None:
            invalid = [
                item
                for item in experiment_ids
                if self._experiment_store.get(item).status != "proven"
            ]
            if invalid:
                raise GolemError(
                    "research_experiment_unproven",
                    "all primitive experiments must have a proven outcome",
                    context={"experiment_ids": invalid},
                )
        with file_lock(self._lock):
            self._load()
            hypothesis = self._get_memory(hypothesis_id)
            if hypothesis.kind != "hypothesis":
                raise GolemError(
                    "research_promotion_invalid",
                    f"expected a hypothesis, got {hypothesis.kind}: {hypothesis_id}",
                )
            if hypothesis.status != "unvalidated":
                raise GolemError(
                    "research_hypothesis_already_resolved",
                    f"hypothesis {hypothesis_id} is already {hypothesis.status}",
                )
            primitive = self._make_node(
                "primitive",
                title or hypothesis.title,
                description=hypothesis.description,
                evidence_ids=evidence,
                attributes={
                    "assertions": {key: True for key in self.REQUIRED_ASSERTIONS},
                    "experiment_ids": list(dict.fromkeys(experiment_ids)),
                },
            )
            primitive.status = "validated"
            primitive.updated_at = time.time()
            hypothesis.status = "validated"
            hypothesis.updated_at = primitive.updated_at
            self._make_edge(
                primitive.id,
                "derived_from",
                hypothesis.id,
                evidence_ids=evidence,
            )
            self._save()
            return primitive

    def create_finding(
        self,
        title: str,
        primitive_ids: list[str],
        *,
        impact: str,
        scope: str,
        evidence_ids: list[str],
    ) -> ResearchNode:
        if scope != "in_scope":
            raise GolemError(
                "research_scope_unconfirmed",
                "a finding can only be created after scope is explicitly confirmed",
                hints=["Use scope='in_scope' only after checking the current program rules."],
                context={"scope": scope},
            )
        if not impact.strip():
            raise GolemError("research_impact_required", "a finding requires a concrete impact")
        evidence = self._check_evidence(evidence_ids)
        if not evidence:
            raise GolemError(
                "research_evidence_required",
                "a finding requires evidence for its claimed impact",
            )
        if not primitive_ids:
            raise GolemError(
                "research_primitive_required",
                "a finding requires at least one validated primitive",
            )
        with file_lock(self._lock):
            self._load()
            primitives = [
                self._get_memory(item) for item in dict.fromkeys(primitive_ids)
            ]
            invalid = [
                item.id
                for item in primitives
                if item.kind != "primitive" or item.status != "validated"
            ]
            if invalid:
                raise GolemError(
                    "research_primitive_unvalidated",
                    "every parent primitive must be validated",
                    context={"primitive_ids": invalid},
                )
            finding = self._make_node(
                "finding",
                title,
                description=impact,
                evidence_ids=evidence,
                attributes={"scope": scope, "impact": impact.strip()},
            )
            finding.status = "validated"
            finding.updated_at = time.time()
            for primitive in primitives:
                self._make_edge(
                    finding.id,
                    "parent_of",
                    primitive.id,
                    evidence_ids=evidence,
                )
            self._save()
            return finding

    def get(self, node_id: str) -> ResearchNode:
        self._load()
        return self._get_memory(node_id)

    def nodes(self, *, kind: str | None = None, status: str | None = None) -> list[ResearchNode]:
        if kind is not None:
            self._check_kind(kind)
        self._load()
        items = sorted(self._nodes.values(), key=lambda item: item.created_at)
        return [
            item
            for item in items
            if (kind is None or item.kind == kind)
            and (status is None or item.status == status)
        ]

    def edges(self) -> list[ResearchEdge]:
        self._load()
        return sorted(self._edges.values(), key=lambda item: item.created_at)

    def summary(self) -> dict:
        self._load()
        counts = {kind: 0 for kind in sorted(self.NODE_KINDS)}
        for node in self._nodes.values():
            counts[node.kind] += 1
        return {
            "session": self.session_name,
            "counts": counts,
            "edges": len(self._edges),
            "unvalidated_hypotheses": [
                item.to_dict()
                for item in self._nodes.values()
                if item.kind == "hypothesis" and item.status == "unvalidated"
            ],
            "validated_findings": [
                item.to_dict()
                for item in self._nodes.values()
                if item.kind == "finding" and item.status == "validated"
            ],
            "graph_path": str(self._index),
        }

    def export_snapshot(self) -> dict:
        """Return a deterministic, read-only graph snapshot with a full digest."""
        self._load()
        payload = {
            "schema_version": 1,
            "session": self.session_name,
            "nodes": [
                item.to_dict()
                for item in sorted(self._nodes.values(), key=lambda value: value.id)
            ],
            "edges": [
                item.to_dict()
                for item in sorted(self._edges.values(), key=lambda value: value.id)
            ],
        }
        encoded = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode()
        return {**payload, "sha256": hashlib.sha256(encoded).hexdigest()}

    def _make_node(
        self,
        kind: str,
        title: str,
        *,
        description: str = "",
        evidence_ids: list[str] | None = None,
        attributes: dict | None = None,
    ) -> ResearchNode:
        now = time.time()
        node = ResearchNode(
            id=f"{kind[:4]}_{uuid.uuid4().hex[:10]}",
            kind=kind,
            title=title.strip(),
            description=description.strip(),
            status="unvalidated" if kind == "hypothesis" else "recorded",
            created_at=now,
            updated_at=now,
            evidence_ids=evidence_ids or [],
            attributes=attributes or {},
        )
        self._nodes[node.id] = node
        return node

    def _make_edge(
        self,
        source: str,
        relation: str,
        target: str,
        *,
        evidence_ids: list[str] | None = None,
        attributes: dict | None = None,
    ) -> ResearchEdge:
        edge = ResearchEdge(
            id=f"edge_{uuid.uuid4().hex[:10]}",
            source=source,
            relation=relation,
            target=target,
            created_at=time.time(),
            evidence_ids=evidence_ids or [],
            attributes=attributes or {},
        )
        self._edges[edge.id] = edge
        return edge

    def _get_memory(self, node_id: str) -> ResearchNode:
        try:
            return self._nodes[node_id]
        except KeyError as exc:
            raise GolemError(
                "research_node_not_found", f"research node does not exist: {node_id}"
            ) from exc

    def _check_kind(self, kind: str) -> None:
        if kind not in self.NODE_KINDS:
            raise GolemError(
                "research_kind_invalid",
                f"unsupported research node kind: {kind}",
                hints=[f"Use one of: {', '.join(sorted(self.NODE_KINDS))}."],
            )

    def _check_evidence(self, evidence_ids: list[str]) -> list[str]:
        evidence = list(dict.fromkeys(evidence_ids))
        if self._evidence_store is not None:
            missing = [item for item in evidence if self._evidence_store.get(item) is None]
            if missing:
                raise GolemError(
                    "research_evidence_not_found",
                    "one or more evidence items do not exist",
                    context={"evidence_ids": missing},
                )
        return evidence

    def _load(self) -> None:
        if not self._index.exists():
            self._nodes = {}
            self._edges = {}
            return
        try:
            raw = json.loads(self._index.read_text())
            self._nodes = {
                item["id"]: ResearchNode(**item) for item in raw.get("nodes", [])
            }
            self._edges = {
                item["id"]: ResearchEdge(**item) for item in raw.get("edges", [])
            }
        except (json.JSONDecodeError, OSError, TypeError, KeyError) as exc:
            raise GolemError(
                "research_graph_corrupt",
                f"cannot read research graph at {self._index}",
                hints=["Preserve the file for recovery before replacing it."],
                context={"exception": str(exc)},
                recoverable=False,
            ) from exc

    def _save(self) -> None:
        temporary = self._index.with_suffix(".json.tmp")
        temporary.write_text(
            json.dumps(
                {
                    "version": 1,
                    "nodes": [
                        item.to_dict()
                        for item in sorted(
                            self._nodes.values(), key=lambda value: value.created_at
                        )
                    ],
                    "edges": [
                        item.to_dict()
                        for item in sorted(
                            self._edges.values(), key=lambda value: value.created_at
                        )
                    ],
                },
                indent=2,
                default=str,
            )
            + "\n"
        )
        temporary.replace(self._index)
