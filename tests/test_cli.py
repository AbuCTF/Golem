from __future__ import annotations

import argparse
import json
import sys

import pytest

from golem.cli import _capture_duration, main


@pytest.mark.parametrize(
    ("value", "expected"), [("0", 0.0), ("10.5", 10.5), ("3600", 3600.0)]
)
def test_capture_duration_accepts_bounded_values(value, expected):
    assert _capture_duration(value) == expected


@pytest.mark.parametrize("value", ["-1", "3600.1", "forever"])
def test_capture_duration_rejects_before_instrumentation(value):
    with pytest.raises(argparse.ArgumentTypeError):
        _capture_duration(value)


def test_api_diff_cli_validates_without_executing(tmp_path, monkeypatch, capsys):
    plan = {
        "schema_version": 1,
        "id": "cli-validation",
        "request": {
            "id": "read",
            "method": "GET",
            "url": "http://127.0.0.1:8080/record",
            "headers": {"Authorization": "Bearer ${secret.token}"},
        },
        "principals": {
            "owner": {"secrets": {"token": {"provider": "env", "key": "OWNER_TOKEN"}}},
            "other": {"secrets": {"token": {"provider": "env", "key": "OTHER_TOKEN"}}},
        },
        "cases": [{
            "id": "other",
            "control_principal": "owner",
            "mutation": {"dimension": "principal", "value": "other"},
        }],
    }
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(plan))
    monkeypatch.setattr(
        sys,
        "argv",
        ["golem", "api-diff", "fixture", "validate", "--plan", str(path), "--json"],
    )

    main()

    payload = json.loads(capsys.readouterr().out)
    assert payload["validated"] is True
    assert payload["executed"] is False
