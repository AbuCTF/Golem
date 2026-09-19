from __future__ import annotations

import pytest

from golem.account_lab import AccountLabStore
from golem.errors import GolemError
from golem.evidence import EvidenceStore


def _manifest() -> dict[str, object]:
    return {
        "version": 1,
        "name": "tokenomy-two-account",
        "package": "com.example.target",
        "accounts": [
            {
                "alias": "alice",
                "session": "target-alice",
                "role": "resource owner",
                "credential_env_keys": ["TARGET_ALICE_EMAIL", "TARGET_ALICE_PASSWORD"],
            },
            {
                "alias": "bob",
                "session": "target-bob",
                "role": "separate standard user",
                "credential_env_keys": ["TARGET_BOB_EMAIL", "TARGET_BOB_PASSWORD"],
            },
        ],
    }


def test_account_lab_requires_two_distinct_sessions_and_stores_no_secrets(tmp_path):
    store = AccountLabStore.create_from_dict(_manifest(), base_dir=tmp_path)
    status = store.status()

    assert status["credential_values_stored"] is False
    assert [account["session"] for account in status["accounts"]] == [
        "target-alice",
        "target-bob",
    ]
    assert status["ready"] is False

    invalid = _manifest()
    invalid["accounts"][1]["credential_env_keys"] = ["literal-password"]
    with pytest.raises(GolemError, match="environment variable names"):
        AccountLabStore.create_from_dict(invalid, base_dir=tmp_path / "other")


def test_operator_gate_blocks_account_until_a_human_resolves_it(tmp_path):
    store = AccountLabStore.create_from_dict(_manifest(), base_dir=tmp_path)

    gate = store.request_gate("alice", "otp", "Enter the one-time code in session target-alice.")
    assert store.status()["accounts"][0]["state"] == "blocked"
    with pytest.raises(GolemError, match="pending operator gate"):
        store.set_account_state("alice", "ready", evidence_ids=["ev_login"])

    resolved = store.resolve_gate(gate["id"], "OTP completed by the operator.")
    assert resolved["status"] == "resolved"
    assert store.status()["accounts"][0]["state"] == "automation"


def test_cross_account_matrix_requires_evidence_backed_ready_accounts(tmp_path):
    store = AccountLabStore.create_from_dict(_manifest(), base_dir=tmp_path)

    with pytest.raises(GolemError, match="two evidence-backed accounts"):
        store.matrix()
    with pytest.raises(GolemError, match="at least one evidence ID"):
        store.set_account_state("alice", "ready")

    alice_evidence = EvidenceStore("target-alice", base_dir=tmp_path).capture_custom(
        "alice logged in", description="authenticated account state"
    )
    bob_evidence = EvidenceStore("target-bob", base_dir=tmp_path).capture_custom(
        "bob logged in", description="authenticated account state"
    )
    store.set_account_state("alice", "ready", evidence_ids=[alice_evidence.id])
    store.set_account_state("bob", "ready", evidence_ids=[bob_evidence.id])
    matrix = store.matrix()

    assert [(item["actor"], item["owner"]) for item in matrix["pairs"]] == [
        ("alice", "bob"),
        ("bob", "alice"),
    ]
    assert matrix["verdict"] is None
