from __future__ import annotations

from dataclasses import asdict, dataclass, field
import json
from pathlib import Path
import re
import time
import uuid

from golem import config
from golem.errors import GolemError
from golem.locking import file_lock
from golem.names import validate_session_name


_PACKAGE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+$")
_ALIAS = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
_ENV_KEY = re.compile(r"^[A-Z][A-Z0-9_]{0,127}$")
ACCOUNT_STATES = frozenset({"pending", "automation", "blocked", "ready", "failed"})
GATE_KINDS = frozenset(
    {
        "captcha",
        "otp",
        "email_verification",
        "phone_verification",
        "device_approval",
        "consent",
        "payment",
    }
)


def _fail(message: str, **context: object) -> GolemError:
    return GolemError("account_lab_invalid", message, context=dict(context))


def _text(value: object, label: str, maximum: int) -> str:
    if type(value) is not str or not value.strip() or value != value.strip():
        raise _fail(f"{label} must be non-empty trimmed text")
    if len(value.encode()) > maximum or "\x00" in value:
        raise _fail(f"{label} is too long")
    return value


def _strings(value: object, label: str, maximum: int) -> list[str]:
    if type(value) is not list or len(value) > maximum:
        raise _fail(f"{label} must be a bounded array")
    parsed = [_text(item, f"{label}[{index}]", 128) for index, item in enumerate(value)]
    if len(parsed) != len(set(parsed)):
        raise _fail(f"{label} cannot contain duplicates")
    return parsed


@dataclass
class LabAccount:
    alias: str
    session: str
    role: str
    credential_env_keys: list[str]
    state: str = "pending"
    evidence_ids: list[str] = field(default_factory=list)
    updated_at: float = 0


@dataclass
class OperatorGate:
    id: str
    account: str
    kind: str
    prompt: str
    status: str
    requested_at: float
    resolved_at: float | None = None
    resolution_note: str = ""


@dataclass
class AccountLab:
    version: int
    name: str
    package: str
    created_at: float
    updated_at: float
    accounts: list[LabAccount]
    gates: list[OperatorGate] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


class AccountLabStore:
    def __init__(self, name: str, *, base_dir: Path | None = None) -> None:
        self.name = validate_session_name(name)
        self.base_dir = base_dir or config.ARTIFACTS_DIR
        root = self.base_dir / "account-labs"
        root.mkdir(parents=True, exist_ok=True)
        self.path = root / f"{self.name}.json"
        self.lock = root / f"{self.name}.lock"

    @classmethod
    def create_from_dict(
        cls, document: object, *, base_dir: Path | None = None
    ) -> "AccountLabStore":
        if type(document) is not dict or set(document) != {
            "version",
            "name",
            "package",
            "accounts",
        }:
            raise _fail("account lab manifest fields are invalid")
        if type(document["version"]) is not int or document["version"] != 1:
            raise _fail("account lab manifest version must be 1")
        name = validate_session_name(document["name"])
        package = document["package"]
        if type(package) is not str or _PACKAGE.fullmatch(package) is None:
            raise _fail("account lab package is invalid")
        raw_accounts = document["accounts"]
        if type(raw_accounts) is not list or not 2 <= len(raw_accounts) <= 8:
            raise _fail("account lab requires 2 to 8 accounts")
        accounts = []
        for index, raw in enumerate(raw_accounts):
            if type(raw) is not dict or set(raw) != {
                "alias",
                "session",
                "role",
                "credential_env_keys",
            }:
                raise _fail("account entry fields are invalid", index=index)
            alias = raw["alias"]
            if type(alias) is not str or _ALIAS.fullmatch(alias) is None:
                raise _fail("account alias is invalid", index=index)
            keys = _strings(
                raw["credential_env_keys"],
                f"accounts[{index}].credential_env_keys",
                16,
            )
            if any(_ENV_KEY.fullmatch(key) is None for key in keys):
                raise _fail("credential references must be environment variable names")
            accounts.append(
                LabAccount(
                    alias=alias,
                    session=validate_session_name(raw["session"]),
                    role=_text(raw["role"], f"accounts[{index}].role", 100),
                    credential_env_keys=keys,
                )
            )
        if len({item.alias for item in accounts}) != len(accounts):
            raise _fail("account aliases must be unique")
        if len({item.session for item in accounts}) != len(accounts):
            raise _fail("account sessions must be unique")
        store = cls(name, base_dir=base_dir)
        now = time.time()
        lab = AccountLab(1, name, package, now, now, accounts)
        with file_lock(store.lock):
            if store.path.exists():
                raise GolemError(
                    "account_lab_exists", f"account lab already exists: {name}"
                )
            store._save(lab)
        return store

    def status(self) -> dict[str, object]:
        lab = self._load()
        pending = [gate for gate in lab.gates if gate.status == "pending"]
        return {
            **lab.to_dict(),
            "ready": len(lab.accounts) >= 2
            and all(account.state == "ready" for account in lab.accounts)
            and not pending,
            "pending_gates": len(pending),
            "credential_values_stored": False,
            "verdict": None,
        }

    def set_account_state(
        self, alias: str, state: str, *, evidence_ids: list[str] | None = None
    ) -> dict[str, object]:
        if state not in ACCOUNT_STATES:
            raise _fail("account state is unsupported", state=state)
        evidence = _strings(evidence_ids or [], "evidence_ids", 64)
        if state == "ready" and not evidence:
            raise _fail("ready accounts require at least one evidence ID")
        with file_lock(self.lock):
            lab = self._load()
            account = self._account(lab, alias)
            if state == "ready" and any(
                gate.account == alias and gate.status == "pending" for gate in lab.gates
            ):
                raise _fail("an account with a pending operator gate cannot be ready")
            if state == "ready":
                from golem.evidence import EvidenceStore

                evidence_store = EvidenceStore(account.session, base_dir=self.base_dir)
                for evidence_id in evidence:
                    evidence_store.verify(evidence_id)
            account.state = state
            account.evidence_ids = evidence
            account.updated_at = time.time()
            lab.updated_at = account.updated_at
            self._save(lab)
            return self.status()

    def request_gate(self, alias: str, kind: str, prompt: str) -> dict[str, object]:
        if kind not in GATE_KINDS:
            raise _fail("operator gate kind is unsupported", kind=kind)
        prompt = _text(prompt, "operator gate prompt", 1000)
        with file_lock(self.lock):
            lab = self._load()
            account = self._account(lab, alias)
            if any(
                gate.account == alias and gate.kind == kind and gate.status == "pending"
                for gate in lab.gates
            ):
                raise _fail("an equivalent operator gate is already pending")
            now = time.time()
            gate = OperatorGate(
                id=f"gate_{uuid.uuid4().hex[:10]}",
                account=alias,
                kind=kind,
                prompt=prompt,
                status="pending",
                requested_at=now,
            )
            lab.gates.append(gate)
            account.state = "blocked"
            account.updated_at = now
            lab.updated_at = now
            self._save(lab)
            return asdict(gate)

    def resolve_gate(self, gate_id: str, note: str) -> dict[str, object]:
        note = _text(note, "operator gate resolution note", 1000)
        with file_lock(self.lock):
            lab = self._load()
            try:
                gate = next(item for item in lab.gates if item.id == gate_id)
            except StopIteration as exc:
                raise GolemError(
                    "operator_gate_not_found", f"operator gate does not exist: {gate_id}"
                ) from exc
            if gate.status != "pending":
                raise _fail("operator gate is already resolved")
            now = time.time()
            gate.status = "resolved"
            gate.resolved_at = now
            gate.resolution_note = note
            account = self._account(lab, gate.account)
            account.state = "automation"
            account.updated_at = now
            lab.updated_at = now
            self._save(lab)
            return asdict(gate)

    def matrix(self) -> dict[str, object]:
        lab = self._load()
        ready = [account for account in lab.accounts if account.state == "ready"]
        if len(ready) < 2:
            raise GolemError(
                "account_lab_not_ready",
                "at least two evidence-backed accounts must be ready",
            )
        pairs = [
            {
                "actor": actor.alias,
                "actor_session": actor.session,
                "owner": owner.alias,
                "owner_session": owner.session,
                "status": "unassessed",
            }
            for actor in ready
            for owner in ready
            if actor.alias != owner.alias
        ]
        return {
            "lab": lab.name,
            "package": lab.package,
            "accounts": len(ready),
            "pairs": pairs,
            "verdict": None,
        }

    def _load(self) -> AccountLab:
        try:
            raw = json.loads(self.path.read_text())
            accounts = [LabAccount(**item) for item in raw.pop("accounts")]
            gates = [OperatorGate(**item) for item in raw.pop("gates", [])]
            lab = AccountLab(accounts=accounts, gates=gates, **raw)
        except FileNotFoundError as exc:
            raise GolemError(
                "account_lab_not_found", f"account lab does not exist: {self.name}"
            ) from exc
        except (json.JSONDecodeError, OSError, TypeError, KeyError) as exc:
            raise GolemError(
                "account_lab_corrupt",
                f"cannot read account lab: {self.name}",
                recoverable=False,
            ) from exc
        return lab

    def _save(self, lab: AccountLab) -> None:
        temporary = self.path.with_suffix(".json.tmp")
        temporary.write_text(json.dumps(lab.to_dict(), indent=2) + "\n")
        temporary.replace(self.path)

    @staticmethod
    def _account(lab: AccountLab, alias: str) -> LabAccount:
        try:
            return next(account for account in lab.accounts if account.alias == alias)
        except StopIteration as exc:
            raise GolemError(
                "account_not_found", f"account alias does not exist: {alias}"
            ) from exc
