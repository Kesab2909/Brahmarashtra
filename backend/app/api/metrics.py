"""Protected operator telemetry & system health metrics endpoint."""

from __future__ import annotations

import time
from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import require_operator
from app.config import settings
from app.db.models import JobQueue, JobStatus, Source
from app.db.session import engine, get_db
from app.observability import APP_STARTED_AT, APP_STARTED_MONOTONIC

router = APIRouter(
    tags=["observability"],
    dependencies=[Depends(require_operator)],
)


class DbPoolMetrics(BaseModel):
    """SQLAlchemy connection pool telemetry."""

    pool_class: str
    size: int | None = None
    checked_in: int | None = None
    checked_out: int | None = None
    overflow: int | None = None


class JobQueueMetrics(BaseModel):
    """Background SKIP LOCKED queue counts grouped by status."""

    PENDING: int = 0
    RUNNING: int = 0
    COMPLETED: int = 0
    FAILED: int = 0
    DEAD_LETTER: int = 0
    total: int = 0


class ConnectorSourceRunItem(BaseModel):
    """Recent connector source run metadata."""

    name: str
    channel_type: str
    last_run_at: datetime | None
    precision_rate: float | None


class ConnectorRuns24hSummary(BaseModel):
    """24-hour connector and background job execution summary."""

    active_sources: int
    sources_run_last_24h: int
    recent_sources: list[ConnectorSourceRunItem]
    jobs_last_24h: JobQueueMetrics


class SystemMetricsResponse(BaseModel):
    """Operator-authenticated system health, pool, queue, and 24h run summary."""

    status: str
    environment: str
    uptime_seconds: float
    started_at: datetime
    db_pool: DbPoolMetrics
    job_queue: JobQueueMetrics
    connector_runs_24h: ConnectorRuns24hSummary


def _inspect_db_pool() -> DbPoolMetrics:
    pool = engine.sync_engine.pool
    pool_class = type(pool).__name__

    def _call_int(attr: str) -> int | None:
        fn = getattr(pool, attr, None)
        if callable(fn):
            try:
                return int(fn())
            except Exception:
                return None
        return None

    return DbPoolMetrics(
        pool_class=pool_class,
        size=_call_int("size"),
        checked_in=_call_int("checkedin"),
        checked_out=_call_int("checkedout"),
        overflow=_call_int("overflow"),
    )


def _rows_to_job_metrics(rows: list[tuple[JobStatus, int]]) -> JobQueueMetrics:
    counts = {status.value: 0 for status in JobStatus}
    for st, cnt in rows:
        counts[st.value] = int(cnt)
    return JobQueueMetrics(
        PENDING=counts["PENDING"],
        RUNNING=counts["RUNNING"],
        COMPLETED=counts["COMPLETED"],
        FAILED=counts["FAILED"],
        DEAD_LETTER=counts["DEAD_LETTER"],
        total=sum(counts.values()),
    )


@router.get("/metrics", response_model=SystemMetricsResponse)
async def get_system_metrics(
    db: Annotated[AsyncSession, Depends(get_db)],
) -> SystemMetricsResponse:
    """Return uptime, DB pool state, job_queue depth, and 24h connector run summary."""
    now = datetime.now(UTC)
    cutoff_24h = now - timedelta(hours=24)

    queue_rows = (
        await db.execute(
            select(JobQueue.status, func.count(JobQueue.id)).group_by(JobQueue.status)
        )
    ).all()
    queue_metrics = _rows_to_job_metrics(list(queue_rows))

    jobs_24h_rows = (
        await db.execute(
            select(JobQueue.status, func.count(JobQueue.id))
            .where(JobQueue.created_at >= cutoff_24h)
            .group_by(JobQueue.status)
        )
    ).all()
    jobs_24h_metrics = _rows_to_job_metrics(list(jobs_24h_rows))

    sources = (await db.scalars(select(Source).order_by(Source.name.asc()))).all()
    active_sources = sum(1 for s in sources if s.is_active)
    recent_sources: list[ConnectorSourceRunItem] = []
    sources_run_24h = 0
    for src in sources:
        if src.last_run_at is not None and src.last_run_at >= cutoff_24h:
            sources_run_24h += 1
            recent_sources.append(
                ConnectorSourceRunItem(
                    name=src.name,
                    channel_type=src.channel_type.value,
                    last_run_at=src.last_run_at,
                    precision_rate=src.precision_rate,
                )
            )

    return SystemMetricsResponse(
        status="ok",
        environment=settings.ENVIRONMENT,
        uptime_seconds=round(max(0.0, time.monotonic() - APP_STARTED_MONOTONIC), 3),
        started_at=APP_STARTED_AT,
        db_pool=_inspect_db_pool(),
        job_queue=queue_metrics,
        connector_runs_24h=ConnectorRuns24hSummary(
            active_sources=active_sources,
            sources_run_last_24h=sources_run_24h,
            recent_sources=recent_sources,
            jobs_last_24h=jobs_24h_metrics,
        ),
    )
