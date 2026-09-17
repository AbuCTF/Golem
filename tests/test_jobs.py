from __future__ import annotations

import asyncio

import pytest

from golem.errors import GolemError
from golem.jobs import JobManager


def test_job_manager_reports_completion_and_failure():
    async def exercise():
        manager = JobManager()

        completed = manager.start("demo", lambda: _value({"path": "/tmp/report.json"}))
        failed = manager.start("broken", _failure)
        await asyncio.gather(completed.task, failed.task)
        return completed, failed

    completed, failed = asyncio.run(exercise())
    assert completed.status == "completed"
    assert completed.to_dict()["result"]["path"] == "/tmp/report.json"
    assert failed.status == "failed"
    assert failed.error["code"] == "demo_failed"


def test_job_manager_cancellation_is_explicit_and_idempotent():
    async def exercise():
        manager = JobManager()
        job = manager.start("slow", _slow)
        await asyncio.sleep(0)
        await manager.cancel(job.id)
        await manager.cancel(job.id)
        return job

    job = asyncio.run(exercise())
    assert job.status == "cancelled"
    assert job.to_dict()["ok"] is False


def test_unknown_job_has_recovery_hint():
    manager = JobManager()
    with pytest.raises(GolemError) as failure:
        manager.get("job_missing")
    assert failure.value.code == "job_not_found"
    assert failure.value.hints


def test_job_history_stays_bounded_after_tasks_finish():
    async def exercise():
        manager = JobManager(max_jobs=1)
        first = manager.start("first", lambda: _value(1))
        second = manager.start("second", lambda: _value(2))
        await asyncio.gather(first.task, second.task)
        return manager

    manager = asyncio.run(exercise())
    assert len(manager.list()) == 1
    assert manager.list()[0].status == "completed"


async def _value(value):
    await asyncio.sleep(0)
    return value


async def _failure():
    await asyncio.sleep(0)
    raise GolemError("demo_failed", "the demo failed")


async def _slow():
    await asyncio.sleep(60)
