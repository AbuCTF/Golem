from __future__ import annotations

import asyncio
import sys

import pytest

from golem.errors import CommandError
from golem.runner import run, run_bounded


def test_runner_captures_output():
    result = asyncio.run(run([sys.executable, "-c", "print('ready')"]))
    assert result.returncode == 0
    assert result.stdout.strip() == "ready"


def test_runner_returns_structured_failure():
    with pytest.raises(CommandError) as failure:
        asyncio.run(run([sys.executable, "-c", "raise SystemExit(9)"]))
    payload = failure.value.to_dict()
    assert payload["error"]["code"] == "command_failed"
    assert payload["error"]["context"]["returncode"] == 9


def test_bounded_runner_keeps_only_output_tails():
    script = "import sys; print('A' * 5000); print('B' * 5000, file=sys.stderr)"
    result = asyncio.run(
        run_bounded(
            [sys.executable, "-c", script],
            max_output_bytes=1024,
        )
    )

    assert len(result.stdout.encode()) <= 1024
    assert len(result.stderr.encode()) <= 1024
    assert result.stdout_truncated is True
    assert result.stderr_truncated is True
    assert result.stdout.rstrip().endswith("A" * 100)
    assert result.stderr.rstrip().endswith("B" * 100)
