from __future__ import annotations

import argparse

import pytest

from golem.cli import _capture_duration


@pytest.mark.parametrize(
    ("value", "expected"), [("0", 0.0), ("10.5", 10.5), ("3600", 3600.0)]
)
def test_capture_duration_accepts_bounded_values(value, expected):
    assert _capture_duration(value) == expected


@pytest.mark.parametrize("value", ["-1", "3600.1", "forever"])
def test_capture_duration_rejects_before_instrumentation(value):
    with pytest.raises(argparse.ArgumentTypeError):
        _capture_duration(value)
