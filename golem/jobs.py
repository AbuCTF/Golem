"""Bounded asynchronous jobs for long-running agent operations."""

from __future__ import annotations

import asyncio
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from golem.errors import GolemError


@dataclass
class Job:
    id: str
    kind: str
    status: str
    created_at: float
    updated_at: float
    result: Any = None
    error: dict | None = None
    task: asyncio.Task | None = field(default=None, repr=False, compare=False)

    def to_dict(self) -> dict:
        payload = {
            "ok": self.status == "completed",
            "job_id": self.id,
            "kind": self.kind,
            "status": self.status,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }
        if self.result is not None:
            payload["result"] = self.result
        if self.error is not None:
            payload["error"] = self.error
        return payload


class JobManager:
    """Own in-process jobs while retaining a compact status history."""

    def __init__(self, *, max_jobs: int = 32):
        if max_jobs < 1:
            raise ValueError("max_jobs must be positive")
        self.max_jobs = max_jobs
        self._jobs: dict[str, Job] = {}

    def start(self, kind: str, operation: Callable[[], Awaitable[Any]]) -> Job:
        """Start an operation and return immediately with a stable job ID."""
        now = time.time()
        job = Job(
            id=f"job_{uuid.uuid4().hex[:12]}",
            kind=kind,
            status="queued",
            created_at=now,
            updated_at=now,
        )
        self._jobs[job.id] = job
        job.task = asyncio.create_task(self._run(job, operation), name=job.id)
        self._evict_finished()
        return job

    async def _run(self, job: Job, operation: Callable[[], Awaitable[Any]]) -> None:
        job.status = "running"
        job.updated_at = time.time()
        try:
            job.result = await operation()
            job.status = "completed"
        except asyncio.CancelledError:
            job.status = "cancelled"
            raise
        except GolemError as exc:
            job.status = "failed"
            job.error = exc.to_dict()["error"]
        except Exception as exc:  # noqa: BLE001 - job boundary serializes failures
            job.status = "failed"
            job.error = {
                "code": "unexpected_error",
                "message": str(exc) or type(exc).__name__,
                "recoverable": False,
                "hints": ["Retry the operation with a smaller scope or golem_doctor."],
                "context": {"exception_type": type(exc).__name__},
            }
        finally:
            job.updated_at = time.time()
            self._evict_finished()

    def get(self, job_id: str) -> Job:
        job = self._jobs.get(job_id)
        if job is None:
            raise GolemError(
                "job_not_found",
                f"job {job_id!r} is not known to this Golem process",
                hints=[
                    "List active jobs and submit the operation again if it was evicted."
                ],
            )
        return job

    def list(self, *, include_finished: bool = True) -> list[Job]:
        jobs = self._jobs.values()
        if not include_finished:
            jobs = (job for job in jobs if job.status in {"queued", "running"})
        return sorted(jobs, key=lambda job: job.created_at, reverse=True)

    async def cancel(self, job_id: str) -> Job:
        job = self.get(job_id)
        if job.task and not job.task.done():
            job.task.cancel()
            try:
                await job.task
            except asyncio.CancelledError:
                pass
        # A task can be cancelled before the event loop gets a chance to enter
        # _run(), leaving the record queued unless the manager closes that gap.
        if job.status in {"queued", "running"}:
            job.status = "cancelled"
            job.updated_at = time.time()
            self._evict_finished()
        return job

    def _evict_finished(self) -> None:
        if len(self._jobs) <= self.max_jobs:
            return
        finished = [
            job
            for job in self._jobs.values()
            if job.status in {"completed", "failed", "cancelled"}
        ]
        for job in sorted(finished, key=lambda item: item.updated_at):
            if len(self._jobs) <= self.max_jobs:
                break
            self._jobs.pop(job.id, None)
