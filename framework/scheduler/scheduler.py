"""
RedTeam Framework - Task Scheduler
Asyncio-based job queue with cron scheduling, rate limiting, and persistence.
"""

from __future__ import annotations

import asyncio
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from typing import Any, Callable, Coroutine, Dict, List, Optional

from framework.core.logger import get_logger

log = get_logger("rtf.scheduler")


class JobStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    SCHEDULED = "scheduled"


@dataclass
class Job:
    id: str
    name: str
    coro_factory: Callable[[], Coroutine]
    status: JobStatus = JobStatus.PENDING
    priority: int = 5                       # lower = higher priority
    created_at: datetime = field(default_factory=datetime.utcnow)
    started_at: Optional[datetime] = None
    finished_at: Optional[datetime] = None
    result: Any = None
    error: Optional[str] = None
    timeout: Optional[int] = None           # seconds
    tags: List[str] = field(default_factory=list)
    # Scheduling
    interval_seconds: Optional[int] = None  # recurring every N seconds
    run_at: Optional[datetime] = None       # one-shot at specific time
    next_run: Optional[datetime] = None     # computed next execution
    _task: Optional[asyncio.Task] = field(default=None, repr=False, compare=False)

    @property
    def elapsed(self) -> Optional[float]:
        if self.started_at and self.finished_at:
            return (self.finished_at - self.started_at).total_seconds()
        return None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "status": self.status.value,
            "priority": self.priority,
            "created_at": self.created_at.isoformat(),
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "finished_at": self.finished_at.isoformat() if self.finished_at else None,
            "elapsed": self.elapsed,
            "error": self.error,
            "tags": self.tags,
            "interval_seconds": self.interval_seconds,
        }


class Scheduler:
    """
    Async job scheduler with:
    - Immediate submission (fire-and-forget or awaitable)
    - Interval-based recurring jobs
    - One-shot delayed jobs
    - Bounded concurrency (max_workers)
    - Job cancellation
    - Status tracking
    """

    def __init__(self, max_workers: int = 10) -> None:
        self._max_workers = max_workers
        self._queue: asyncio.PriorityQueue = asyncio.PriorityQueue()
        self._jobs: Dict[str, Job] = {}
        self._semaphore: Optional[asyncio.Semaphore] = None
        self._running = False
        self._worker_tasks: List[asyncio.Task] = []
        self._scheduler_task: Optional[asyncio.Task] = None

    # ── lifecycle ────────────────────────────────────────────────────

    async def start(self) -> None:
        """Start worker pool and scheduler loop."""
        self._semaphore = asyncio.Semaphore(self._max_workers)
        self._running = True
        # Start worker pool
        self._worker_tasks = [
            asyncio.create_task(self._worker(i), name=f"rtf-worker-{i}")
            for i in range(self._max_workers)
        ]
        # Start scheduler (handles delayed/interval jobs)
        self._scheduler_task = asyncio.create_task(
            self._scheduler_loop(), name="rtf-scheduler"
        )
        log.info(f"Scheduler started with {self._max_workers} workers")

    async def stop(self, timeout: float = 30.0) -> None:
        """Gracefully stop the scheduler."""
        self._running = False
        if self._scheduler_task:
            self._scheduler_task.cancel()
        for task in self._worker_tasks:
            task.cancel()
        await asyncio.gather(*self._worker_tasks, return_exceptions=True)
        log.info("Scheduler stopped")

    # ── job submission ────────────────────────────────────────────────

    def submit(
        self,
        name: str,
        coro_factory: Callable[[], Coroutine],
        priority: int = 5,
        timeout: Optional[int] = None,
        tags: Optional[List[str]] = None,
    ) -> Job:
        """Submit an immediate job. Returns the Job object."""
        job = Job(
            id=str(uuid.uuid4()),
            name=name,
            coro_factory=coro_factory,
            priority=priority,
            timeout=timeout,
            tags=tags or [],
        )
        self._jobs[job.id] = job
        self._queue.put_nowait((priority, datetime.utcnow().timestamp(), job.id))
        log.debug(f"Submitted job {job.id[:8]} → {name}")
        return job

    def schedule_interval(
        self,
        name: str,
        coro_factory: Callable[[], Coroutine],
        interval_seconds: int,
        run_immediately: bool = True,
        priority: int = 5,
        tags: Optional[List[str]] = None,
    ) -> Job:
        """Submit a recurring job that runs every N seconds."""
        next_run = datetime.utcnow() if run_immediately else (
            datetime.utcnow() + timedelta(seconds=interval_seconds)
        )
        job = Job(
            id=str(uuid.uuid4()),
            name=name,
            coro_factory=coro_factory,
            status=JobStatus.SCHEDULED,
            priority=priority,
            interval_seconds=interval_seconds,
            next_run=next_run,
            tags=tags or [],
        )
        self._jobs[job.id] = job
        log.info(f"Scheduled recurring job '{name}' every {interval_seconds}s")
        return job

    def schedule_at(
        self,
        name: str,
        coro_factory: Callable[[], Coroutine],
        run_at: datetime,
        priority: int = 5,
        tags: Optional[List[str]] = None,
    ) -> Job:
        """Submit a one-shot job to run at a specific datetime."""
        job = Job(
            id=str(uuid.uuid4()),
            name=name,
            coro_factory=coro_factory,
            status=JobStatus.SCHEDULED,
            priority=priority,
            run_at=run_at,
            next_run=run_at,
            tags=tags or [],
        )
        self._jobs[job.id] = job
        log.info(f"Scheduled one-shot job '{name}' at {run_at.isoformat()}")
        return job

    # ── management ────────────────────────────────────────────────────

    async def wait_for(self, job_id: str, poll_interval: float = 0.5) -> Job:
        """Block until a job completes, fails, or is cancelled."""
        while True:
            job = self._jobs.get(job_id)
            if job is None:
                raise KeyError(f"Unknown job: {job_id}")
            if job.status in (JobStatus.COMPLETED, JobStatus.FAILED, JobStatus.CANCELLED):
                return job
            await asyncio.sleep(poll_interval)

    def cancel(self, job_id: str) -> bool:
        """Cancel a pending or running job."""
        job = self._jobs.get(job_id)
        if not job:
            return False
        if job._task and not job._task.done():
            job._task.cancel()
        job.status = JobStatus.CANCELLED
        log.info(f"Cancelled job {job_id[:8]} ({job.name})")
        return True

    def get_job(self, job_id: str) -> Optional[Job]:
        return self._jobs.get(job_id)

    def list_jobs(
        self,
        status: Optional[JobStatus] = None,
        tag: Optional[str] = None,
    ) -> List[Job]:
        jobs = list(self._jobs.values())
        if status:
            jobs = [j for j in jobs if j.status == status]
        if tag:
            jobs = [j for j in jobs if tag in j.tags]
        return sorted(jobs, key=lambda j: j.created_at, reverse=True)

    def stats(self) -> Dict[str, int]:
        all_jobs = list(self._jobs.values())
        return {
            "total": len(all_jobs),
            "pending": sum(1 for j in all_jobs if j.status == JobStatus.PENDING),
            "running": sum(1 for j in all_jobs if j.status == JobStatus.RUNNING),
            "completed": sum(1 for j in all_jobs if j.status == JobStatus.COMPLETED),
            "failed": sum(1 for j in all_jobs if j.status == JobStatus.FAILED),
            "scheduled": sum(1 for j in all_jobs if j.status == JobStatus.SCHEDULED),
            "cancelled": sum(1 for j in all_jobs if j.status == JobStatus.CANCELLED),
        }

    # ── internal loops ────────────────────────────────────────────────

    async def _worker(self, worker_id: int) -> None:
        """Worker coroutine: pulls jobs from the queue and executes them."""
        while self._running:
            try:
                _, _, job_id = await asyncio.wait_for(
                    self._queue.get(), timeout=1.0
                )
            except asyncio.TimeoutError:
                continue
            except asyncio.CancelledError:
                break

            job = self._jobs.get(job_id)
            if not job or job.status == JobStatus.CANCELLED:
                self._queue.task_done()
                continue

            await self._execute_job(job)
            self._queue.task_done()

    async def _execute_job(self, job: Job) -> None:
        """Execute a single job, updating its status and timing."""
        job.status = JobStatus.RUNNING
        job.started_at = datetime.utcnow()
        log.info(f"[worker] → {job.name} ({job.id[:8]})")

        try:
            coro = job.coro_factory()
            if job.timeout:
                result = await asyncio.wait_for(coro, timeout=job.timeout)
            else:
                result = await coro
            job.result = result
            job.status = JobStatus.COMPLETED
            log.info(f"[worker] ✓ {job.name} ({job.id[:8]})")
        except asyncio.CancelledError:
            job.status = JobStatus.CANCELLED
        except asyncio.TimeoutError:
            job.status = JobStatus.FAILED
            job.error = f"Timed out after {job.timeout}s"
            log.warning(f"[worker] ✗ timeout: {job.name}")
        except Exception as exc:
            job.status = JobStatus.FAILED
            job.error = str(exc)
            log.error(f"[worker] ✗ error in {job.name}: {exc}")
        finally:
            job.finished_at = datetime.utcnow()

    async def _scheduler_loop(self) -> None:
        """Check for scheduled jobs that are due to run."""
        while self._running:
            now = datetime.utcnow()
            for job in list(self._jobs.values()):
                if job.status != JobStatus.SCHEDULED:
                    continue
                if job.next_run and job.next_run <= now:
                    # Dispatch to queue
                    job.status = JobStatus.PENDING
                    self._queue.put_nowait(
                        (job.priority, now.timestamp(), job.id)
                    )
                    # Reschedule if recurring
                    if job.interval_seconds:
                        # Re-register a new job for next run
                        next_job = Job(
                            id=str(uuid.uuid4()),
                            name=job.name,
                            coro_factory=job.coro_factory,
                            status=JobStatus.SCHEDULED,
                            priority=job.priority,
                            interval_seconds=job.interval_seconds,
                            next_run=now + timedelta(seconds=job.interval_seconds),
                            tags=job.tags,
                        )
                        self._jobs[next_job.id] = next_job
                    else:
                        # One-shot: leave status as PENDING / completed later
                        pass

            await asyncio.sleep(1.0)


# Module-level singleton
scheduler = Scheduler()
