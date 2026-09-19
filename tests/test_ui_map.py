import json

import pytest

from golem.errors import GolemError
from golem.observe import Element
from golem.ui_map import UIMapStore, build_observation, normalize_label


def element(
    index,
    text,
    *,
    resource_id="",
    content_desc="",
    clickable=True,
    scrollable=False,
    editable=False,
):
    return Element(
        idx=index,
        cls="android.widget.EditText" if editable else "android.widget.Button",
        text=text,
        resource_id=resource_id,
        content_desc=content_desc,
        bounds=(0, index * 100, 500, index * 100 + 80),
        clickable=clickable,
        scrollable=scrollable,
        editable=editable,
        checked=None,
        enabled=True,
    )


def test_observation_is_stable_across_dynamic_numbers_and_redacts_ui_values():
    first = build_observation(
        "com.example.app",
        ".MainActivity",
        "natural",
        [
            element(0, "Balance 123.45"),
            element(1, "person@example.com"),
            element(2, "hunter2", resource_id="password", editable=True),
        ],
    )
    second = build_observation(
        "com.example.app",
        ".MainActivity",
        "natural",
        [
            element(0, "Balance 999.01"),
            element(1, "other@example.net"),
            element(2, "different", resource_id="password", editable=True),
        ],
    )

    assert first["id"] == second["id"]
    serialized = json.dumps(first)
    assert "person@example.com" not in serialized
    assert "hunter2" not in serialized
    assert "<email>" in serialized
    assert "<secret-field>" in serialized


def test_candidate_planning_is_conservative_for_gates_and_consequential_actions():
    observation = build_observation(
        "com.example.app",
        ".MainActivity",
        "natural",
        [
            element(0, "Continue"),
            element(1, "Enter OTP"),
            element(2, "Delete account"),
            element(3, "Send funds"),
            element(4, "Sign in"),
        ],
    )
    candidates = observation["candidates"]

    assert candidates[0]["autonomous"] is True
    assert candidates[1]["operator_gate"] == "otp"
    assert candidates[1]["autonomous"] is False
    assert candidates[2]["classification"] == "destructive"
    assert candidates[3]["classification"] == "high_risk"
    assert candidates[4]["classification"] == "remote_write"


def test_store_tracks_states_candidates_transitions_and_never_claims_completion(tmp_path):
    store = UIMapStore.create("venice", "com.ai.venice", base_dir=tmp_path)
    first = store.observe(
        "com.ai.venice",
        ".MainActivity",
        "natural",
        [element(0, "Continue")],
    )
    second = store.observe(
        "com.ai.venice",
        ".ChatActivity",
        "natural",
        [element(0, "Message", editable=True)],
    )
    candidate = first["candidates"][0]
    transition = store.record_transition(
        first["id"],
        candidate["id"],
        "reached",
        next_state_id=second["id"],
        evidence_id="evidence-1",
    )

    status = store.status()
    assert transition["next_state_id"] == second["id"]
    assert status["states"] == 2
    assert status["transitions"] == 1
    assert status["unvisited_candidates"] == 1
    assert status["complete"] is False
    assert status["verdict"] is None
    updated = store.candidates(first["id"])["candidates"][0]
    assert updated["attempts"] == 1
    assert updated["outcomes"] == {"reached": 1}


def test_store_rejects_cross_package_observations(tmp_path):
    store = UIMapStore.create("target", "com.example.app", base_dir=tmp_path)
    with pytest.raises(GolemError, match="does not match"):
        store.observe(
            "com.other.app",
            ".MainActivity",
            "natural",
            [element(0, "Continue")],
        )


def test_label_normalization_strips_addresses_urls_tokens_and_numbers():
    value = normalize_label(
        "https://example.com/path 0x1111111111111111111111111111111111111111 "
        "abcdefghijklmnopqrstuvwxyz123456 4400"
    )
    assert value == "<url> <address> <token> <n>"
