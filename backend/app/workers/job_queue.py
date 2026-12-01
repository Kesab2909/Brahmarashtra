"""PostgreSQL FOR UPDATE SKIP LOCKED job queue helpers with exponential backoff."""

import uuid
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import JobQueue, JobStatus


async def enqueue_job(
    db: AsyncSession,
    job_type: str,
    payload: dict[str, Any] | None = None,
    run_after: datetime | None = None,
    max_attempts: int = 3,
) -> JobQueue:
    """Enqueue a background job in PENDING status."""
    job = JobQueue(
        job_type=job_type,
        payload=payload or {},
        status=JobStatus.PENDING,
        attempts=0,
        max_attempts=max_attempts,
        run_after=run_after or datetime.now(UTC),
    )
    db.add(job)
    await db.commit()
    await db.refresh(job)
    return job


async def claim_next_job(
    db: AsyncSession,
    job_types: Sequence[str] | None = None,
    *,
    commit: bool = True,
) -> JobQueue | None:
    """Atomically claim the next ready PENDING job via FOR UPDATE SKIP LOCKED."""
    stmt = (
        select(JobQueue)
        .where(
            JobQueue.status == JobStatus.PENDING,
            JobQueue.run_after <= func.now(),
        )
        .order_by(JobQueue.run_after.asc(), JobQueue.created_at.asc())
        .with_for_update(skip_locked=True)
        .limit(1)
    )
    if job_types:
        stmt = stmt.where(JobQueue.job_type.in_(list(job_types)))

    job = await db.scalar(stmt)
    if job is None:
        return None

    job.status = JobStatus.RUNNING
    job.locked_at = datetime.now(UTC)
    await db.flush()
    if commit:
        await db.commit()
        await db.refresh(job)
    return job


async def complete_job(
    db: AsyncSession,
    job_id: uuid.UUID,
) -> JobQueue:
    """Mark a claimed job as COMPLETED and clear its lock timestamp."""
    job = await db.get(JobQueue, job_id)
    if job is None:
        raise ValueError(f"Job {job_id} not found")

    job.status = JobStatus.COMPLETED
    job.locked_at = None
    await db.commit()
    await db.refresh(job)
    return job


async def fail_job(
    db: AsyncSession,
    job_id: uuid.UUID,
    error_msg: str,
) -> JobQueue:
    """Record a job failure and schedule exponential backoff retry or DEAD_LETTER."""
    job = await db.get(JobQueue, job_id)
    if job is None:
        raise ValueError(f"Job {job_id} not found")

    job.attempts += 1
    job.last_error = error_msg
    job.locked_at = None

    if job.attempts >= job.max_attempts:
        job.status = JobStatus.DEAD_LETTER
    else:
        backoff_seconds = 2 * (2 ** job.attempts)
        job.status = JobStatus.PENDING
        job.run_after = datetime.now(UTC) + timedelta(seconds=backoff_seconds)

    await db.commit()
    await db.refresh(job)
    return job
