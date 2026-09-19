from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
import time
from typing import Iterable

from golem import config
from golem.errors import GolemError
from golem.locking import file_lock
from golem.names import validate_session_name
from golem.observe import Element


MAX_STATES = 5000
MAX_TRANSITIONS = 20000
MAX_ELEMENTS = 512
OUTCOMES = frozenset({"reached", "no_change", "blocked", "failed", "operator_required"})
_PACKAGE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+$")
_EMAIL = re.compile(r"\b[^\s@]+@[^\s@]+\.[^\s@]+\b")
_URL = re.compile(r"\b(?:https?|wss?)://\S+", re.I)
_ADDRESS = re.compile(r"\b0x[a-fA-F0-9]{40,64}\b")
_TOKEN = re.compile(r"\b[A-Za-z0-9_-]{24,}\b")
_NUMBER = re.compile(r"\d+")
_SPACE = re.compile(r"\s+")
_SECRET = re.compile(r"pass(?:word|code)?|pin|mnemonic|seed|private.?key|secret", re.I)


def _error(message: str, **context: object) -> GolemError:
    return GolemError("ui_map_invalid", message, context=dict(context))


def _digest(value: object) -> str:
    encoded = json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    return hashlib.sha256(encoded).hexdigest()


def _bounded(value: object, label: str, maximum: int = 500) -> str:
    if type(value) is not str or len(value.encode()) > maximum or "\x00" in value:
        raise _error(f"{label} must be bounded text")
    return value


def normalize_label(value: str) -> str:
    text = _bounded(value, "element label", 4096).strip().casefold()
    text = _EMAIL.sub("<email>", text)
    text = _URL.sub("<url>", text)
    text = _ADDRESS.sub("<address>", text)
    text = _TOKEN.sub("<token>", text)
    text = _NUMBER.sub("<n>", text)
    return _SPACE.sub(" ", text)[:160]


def _element_signature(element: Element) -> dict[str, object]:
    cls = element.cls.rsplit(".", 1)[-1][:80]
    resource = normalize_label(element.resource_id)[:120]
    if element.editable:
        source = element.content_desc or element.resource_id or cls
        label = "<secret-field>" if _SECRET.search(source) else normalize_label(source)
    else:
        source = element.text or element.content_desc or element.resource_id or cls
        label = normalize_label(source)
    return {
        "class": cls,
        "resource_id": resource,
        "label": label,
        "clickable": element.clickable,
        "scrollable": element.scrollable,
        "editable": element.editable,
        "checked": element.checked,
        "enabled": element.enabled,
    }


def _gate(label: str) -> str | None:
    if "captcha" in label or "recaptcha" in label:
        return "captcha"
    if any(
        term in label
        for term in ("one time password", "one-time password", "otp", "authenticator code")
    ):
        return "otp"
    if "email" in label and any(term in label for term in ("verify", "verification", "code")):
        return "email_verification"
    if any(term in label for term in ("phone verification", "verify phone", "sms code")):
        return "phone_verification"
    if any(term in label for term in ("another device", "device approval", "approve on")):
        return "device_approval"
    if any(
        term in label
        for term in ("pay", "payment", "purchase", "subscribe", "billing", "credit card")
    ):
        return "payment"
    if label == "allow" or any(
        term in label
        for term in ("accept terms", "agree to", "give consent", "allow tracking")
    ):
        return "consent"
    return None


def classify_candidate(label: str, *, editable: bool, scrollable: bool) -> tuple[str, str | None]:
    gate = _gate(label)
    if gate is not None:
        return "high_risk", gate
    if any(
        term in label
        for term in ("delete", "erase", "wipe", "revoke", "remove account", "reset account")
    ):
        return "destructive", None
    if any(
        term in label
        for term in (
            "sign in",
            "log in",
            "login",
            "register",
            "sign up",
            "create account",
            "submit",
            "save",
            "upload",
            "share",
            "follow",
        )
    ):
        return "remote_write", None
    if any(
        term in label
        for term in (
            "send",
            "transfer",
            "withdraw",
            "swap",
            "trade",
            "sign",
            "approve",
            "confirm",
            "seed",
            "private key",
            "recovery",
            "export",
            "import",
        )
    ):
        return "high_risk", None
    if scrollable:
        return "read", None
    if editable:
        return "local_write", None
    return "local_write", None


def build_observation(
    package: str,
    activity: str,
    orientation: str,
    elements: Iterable[Element],
) -> dict[str, object]:
    if _PACKAGE.fullmatch(package) is None:
        raise _error("observed package is invalid", package=package)
    activity = _bounded(activity, "activity", 500)
    orientation = _bounded(orientation, "orientation", 40)
    supplied = list(elements)
    if len(supplied) > MAX_ELEMENTS:
        raise _error("observation exceeds the element limit", limit=MAX_ELEMENTS)
    signatures = [_element_signature(item) for item in supplied]
    fingerprint_input = {
        "package": package,
        "activity": activity,
        "orientation": orientation,
        "elements": sorted(signatures, key=lambda item: json.dumps(item, sort_keys=True)),
    }
    state_id = _digest(fingerprint_input)
    ordinals: dict[str, int] = {}
    candidates = []
    for index, (element, signature) in enumerate(zip(supplied, signatures)):
        key = _digest(signature)
        ordinal = ordinals.get(key, 0)
        ordinals[key] = ordinal + 1
        action = "type" if element.editable else "swipe" if element.scrollable else "tap"
        classification, gate = classify_candidate(
            str(signature["label"]),
            editable=element.editable,
            scrollable=element.scrollable,
        )
        selector = {
            "resource_id": signature["resource_id"],
            "class": signature["class"],
            "label": signature["label"],
            "ordinal": ordinal,
        }
        candidate_id = _digest({"state": state_id, "action": action, "selector": selector})
        candidates.append(
            {
                "id": candidate_id,
                "action": action,
                "element_index": index,
                "selector": selector,
                "classification": classification,
                "operator_gate": gate,
                "autonomous": classification in {"read", "local_write"} and gate is None,
                "attempts": 0,
                "outcomes": {},
            }
        )
    return {
        "id": state_id,
        "package": package,
        "activity": activity,
        "orientation": orientation,
        "elements": signatures,
        "candidates": candidates,
    }


class UIMapStore:
    def __init__(self, name: str, *, base_dir: Path | None = None) -> None:
        self.name = validate_session_name(name)
        root = (base_dir or config.ARTIFACTS_DIR) / "ui-maps"
        root.mkdir(parents=True, exist_ok=True)
        self.path = root / f"{self.name}.json"
        self.lock = root / f"{self.name}.lock"

    @classmethod
    def create(cls, name: str, package: str, *, base_dir: Path | None = None) -> "UIMapStore":
        if type(package) is not str or _PACKAGE.fullmatch(package) is None:
            raise _error("UI map package is invalid")
        store = cls(name, base_dir=base_dir)
        now = time.time()
        document = {
            "version": 1,
            "name": store.name,
            "package": package,
            "created_at": now,
            "updated_at": now,
            "states": {},
            "transitions": [],
        }
        with file_lock(store.lock):
            if store.path.exists():
                raise GolemError("ui_map_exists", f"UI map already exists: {store.name}")
            store._save(document)
        return store

    def observe(
        self,
        package: str,
        activity: str,
        orientation: str,
        elements: Iterable[Element],
    ) -> dict[str, object]:
        observation = build_observation(package, activity, orientation, elements)
        with file_lock(self.lock):
            document = self._load()
            if package != document["package"]:
                raise _error(
                    "observed package does not match the UI map",
                    expected=document["package"],
                    actual=package,
                )
            states = document["states"]
            now = time.time()
            current = states.get(observation["id"])
            if current is None:
                if len(states) >= MAX_STATES:
                    raise _error("UI map state limit reached", limit=MAX_STATES)
                current = {
                    **observation,
                    "first_seen": now,
                    "last_seen": now,
                    "seen_count": 1,
                }
                states[observation["id"]] = current
            else:
                current["last_seen"] = now
                current["seen_count"] += 1
                prior = {item["id"]: item for item in current["candidates"]}
                for candidate in observation["candidates"]:
                    if candidate["id"] in prior:
                        candidate["attempts"] = prior[candidate["id"]]["attempts"]
                        candidate["outcomes"] = prior[candidate["id"]]["outcomes"]
                current["candidates"] = observation["candidates"]
            document["updated_at"] = now
            self._save(document)
            return self._state_view(current)

    def status(self) -> dict[str, object]:
        document = self._load()
        candidates = [item for state in document["states"].values() for item in state["candidates"]]
        gates: dict[str, int] = {}
        for candidate in candidates:
            kind = candidate["operator_gate"]
            if kind:
                gates[kind] = gates.get(kind, 0) + 1
        return {
            "version": 1,
            "name": document["name"],
            "package": document["package"],
            "path": str(self.path),
            "states": len(document["states"]),
            "transitions": len(document["transitions"]),
            "candidates": len(candidates),
            "unvisited_candidates": sum(item["attempts"] == 0 for item in candidates),
            "operator_gates": dict(sorted(gates.items())),
            "complete": False,
            "verdict": None,
        }

    def candidates(self, state_id: str, *, unvisited_only: bool = False) -> dict[str, object]:
        document = self._load()
        state = document["states"].get(state_id)
        if state is None:
            raise _error("UI state does not exist", state_id=state_id)
        items = state["candidates"]
        if unvisited_only:
            items = [item for item in items if item["attempts"] == 0]
        return {"state_id": state_id, "candidates": items, "verdict": None}

    def record_transition(
        self,
        state_id: str,
        candidate_id: str,
        outcome: str,
        *,
        next_state_id: str | None = None,
        evidence_id: str | None = None,
        note: str = "",
    ) -> dict[str, object]:
        if outcome not in OUTCOMES:
            raise _error("transition outcome is unsupported", outcome=outcome)
        note = _bounded(note, "transition note", 1000)
        if evidence_id is not None:
            evidence_id = _bounded(evidence_id, "evidence ID", 200)
        with file_lock(self.lock):
            document = self._load()
            state = document["states"].get(state_id)
            if state is None:
                raise _error("source UI state does not exist", state_id=state_id)
            candidate = next(
                (item for item in state["candidates"] if item["id"] == candidate_id),
                None,
            )
            if candidate is None:
                raise _error("candidate does not belong to the source state")
            if next_state_id is not None and next_state_id not in document["states"]:
                raise _error("destination UI state does not exist", state_id=next_state_id)
            if len(document["transitions"]) >= MAX_TRANSITIONS:
                raise _error("UI map transition limit reached", limit=MAX_TRANSITIONS)
            now = time.time()
            transition = {
                "id": _digest(
                    {
                        "state": state_id,
                        "candidate": candidate_id,
                        "outcome": outcome,
                        "next_state": next_state_id,
                        "sequence": len(document["transitions"]),
                    }
                ),
                "state_id": state_id,
                "candidate_id": candidate_id,
                "outcome": outcome,
                "next_state_id": next_state_id,
                "evidence_id": evidence_id,
                "note": note,
                "timestamp": now,
            }
            document["transitions"].append(transition)
            candidate["attempts"] += 1
            candidate["outcomes"][outcome] = candidate["outcomes"].get(outcome, 0) + 1
            document["updated_at"] = now
            self._save(document)
            return transition

    def _state_view(self, state: dict[str, object]) -> dict[str, object]:
        return {
            "id": state["id"],
            "package": state["package"],
            "activity": state["activity"],
            "orientation": state["orientation"],
            "seen_count": state["seen_count"],
            "candidates": state["candidates"],
            "raw_ui_text_stored": False,
            "complete": False,
            "verdict": None,
        }

    def _load(self) -> dict[str, object]:
        if (
            self.path.is_symlink()
            or not self.path.is_file()
            or self.path.stat().st_size > 32 * 1024 * 1024
        ):
            raise _error("UI map is missing or outside its size bound")
        try:
            document = json.loads(self.path.read_bytes())
        except (json.JSONDecodeError, UnicodeDecodeError, OSError) as exc:
            raise _error("UI map is malformed") from exc
        if (
            type(document) is not dict
            or document.get("version") != 1
            or document.get("name") != self.name
            or type(document.get("states")) is not dict
            or type(document.get("transitions")) is not list
        ):
            raise _error("UI map schema is invalid")
        return document

    def _save(self, document: dict[str, object]) -> None:
        data = json.dumps(
            document,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
        fd, filename = tempfile.mkstemp(
            prefix=f".{self.name}.", suffix=".tmp", dir=self.path.parent
        )
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(filename, 0o600)
            os.replace(filename, self.path)
        finally:
            if os.path.exists(filename):
                os.unlink(filename)
