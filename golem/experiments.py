"""Persistent experiment ledger for reproducible security testing."""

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
class ExperimentEvent:
    timestamp: float
    kind: str
    text: str
    evidence_ids: list[str] = field(default_factory=list)
    data: dict = field(default_factory=dict)


@dataclass
class Experiment:
    id: str
    title: str
    hypothesis: str
    scope: str
    status: str
    created_at: float
    updated_at: float
    events: list[ExperimentEvent] = field(default_factory=list)
    conclusion: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


class ExperimentStore:
    """Atomic, append-oriented ledger scoped to one Golem session."""

    VALID_KINDS: ClassVar[set[str]] = {
        "precondition",
        "action",
        "observation",
        "reset",
        "note",
    }
    VALID_OUTCOMES: ClassVar[set[str]] = {
        "proven",
        "rejected",
        "inconclusive",
        "blocked",
    }

    def __init__(self, session_name: str, *, base_dir: Path | None = None):
        self.session_name = validate_session_name(session_name)
        self._dir = (base_dir or config.ARTIFACTS_DIR) / session_name / "experiments"
        self._dir.mkdir(parents=True, exist_ok=True)
        self._index = self._dir / "index.json"
        self._lock = self._dir / "index.lock"
        self._experiments: dict[str, Experiment] = {}
        self._load()

    def start(self, title: str, hypothesis: str, *, scope: str = "") -> Experiment:
        now = time.time()
        experiment = Experiment(
            id=f"exp_{uuid.uuid4().hex[:10]}",
            title=title.strip(),
            hypothesis=hypothesis.strip(),
            scope=scope.strip(),
            status="open",
            created_at=now,
            updated_at=now,
        )
        if not experiment.title or not experiment.hypothesis:
            raise GolemError(
                "experiment_invalid",
                "an experiment requires both a title and a falsifiable hypothesis",
            )
        with file_lock(self._lock):
            self._load()
            self._experiments[experiment.id] = experiment
            self._save()
            return experiment

    def record(
        self,
        experiment_id: str,
        kind: str,
        text: str,
        *,
        evidence_ids: list[str] | None = None,
        data: dict | None = None,
    ) -> Experiment:
        if kind not in self.VALID_KINDS:
            raise GolemError(
                "experiment_event_invalid",
                f"unsupported experiment event kind: {kind}",
                hints=[f"Use one of: {', '.join(sorted(self.VALID_KINDS))}."],
            )
        if not text.strip():
            raise GolemError(
                "experiment_event_invalid", "experiment event text cannot be empty"
            )
        with file_lock(self._lock):
            self._load()
            experiment = self._get_open(experiment_id)
            experiment.events.append(
                ExperimentEvent(
                    timestamp=time.time(),
                    kind=kind,
                    text=text.strip(),
                    evidence_ids=evidence_ids or [],
                    data=data or {},
                )
            )
            experiment.updated_at = time.time()
            self._save()
            return experiment

    def finish(self, experiment_id: str, outcome: str, conclusion: str) -> Experiment:
        if outcome not in self.VALID_OUTCOMES:
            raise GolemError(
                "experiment_outcome_invalid",
                f"unsupported outcome: {outcome}",
                hints=[f"Use one of: {', '.join(sorted(self.VALID_OUTCOMES))}."],
            )
        if not conclusion.strip():
            raise GolemError("experiment_outcome_invalid", "a conclusion is required")
        with file_lock(self._lock):
            self._load()
            experiment = self._get_open(experiment_id)
            experiment.status = outcome
            experiment.conclusion = conclusion.strip()
            experiment.updated_at = time.time()
            self._save()
            return experiment

    def list(self, *, status: str | None = None) -> list[Experiment]:
        self._load()
        items = sorted(self._experiments.values(), key=lambda item: item.created_at)
        return [item for item in items if status is None or item.status == status]

    def get(self, experiment_id: str) -> Experiment:
        self._load()
        return self._get_memory(experiment_id)

    def export_snapshot(self) -> dict:
        """Return a deterministic, read-only ledger snapshot with a full digest."""
        self._load()
        payload = {
            "schema_version": 1,
            "session": self.session_name,
            "experiments": [
                item.to_dict()
                for item in sorted(self._experiments.values(), key=lambda value: value.id)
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

    def _get_memory(self, experiment_id: str) -> Experiment:
        try:
            return self._experiments[experiment_id]
        except KeyError as exc:
            raise GolemError(
                "experiment_not_found",
                f"experiment does not exist: {experiment_id}",
            ) from exc

    def _get_open(self, experiment_id: str) -> Experiment:
        experiment = self._get_memory(experiment_id)
        if experiment.status != "open":
            raise GolemError(
                "experiment_closed",
                f"experiment {experiment_id} is already {experiment.status}",
            )
        return experiment

    def _load(self) -> None:
        if not self._index.exists():
            self._experiments = {}
            return
        try:
            raw = json.loads(self._index.read_text())
            loaded = {}
            for item in raw:
                item["events"] = [
                    ExperimentEvent(**event) for event in item.get("events", [])
                ]
                experiment = Experiment(**item)
                loaded[experiment.id] = experiment
            self._experiments = loaded
        except (json.JSONDecodeError, OSError, TypeError, KeyError) as exc:
            raise GolemError(
                "experiment_index_corrupt",
                f"cannot read experiment ledger at {self._index}",
                hints=["Preserve the file for recovery before replacing it."],
                context={"exception": str(exc)},
                recoverable=False,
            ) from exc

    def _save(self) -> None:
        temporary = self._index.with_suffix(".json.tmp")
        temporary.write_text(
            json.dumps(
                [
                    item.to_dict()
                    for item in sorted(
                        self._experiments.values(), key=lambda value: value.created_at
                    )
                ],
                indent=2,
                default=str,
            )
            + "\n"
        )
        temporary.replace(self._index)
