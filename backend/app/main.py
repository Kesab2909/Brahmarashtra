"""FastAPI application entrypoint, scheduler lifespan, and system health check."""

import asyncio
import logging
import time
import uuid
from contextlib import asynccontextmanager, suppress
from typing import Annotated

from fastapi import Depends, FastAPI, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.analytics import router as analytics_router
from app.api.deps import auth_router
from app.api.lifecycle import router as lifecycle_router
from app.api.metrics import router as metrics_router
from app.api.opportunities import router as opportunities_router
from app.api.outreach import router as outreach_router
from app.config import settings
from app.db.session import AsyncSessionLocal, engine, get_db
from app.observability import (
    configure_logging,
    init_sentry,
    request_id_ctx,
    sanitize_request_id,
)
from app.services.intent_filter import ensure_opportunity_columns, run_fast_prune_noise
from app.workers.scheduler import (
    create_scheduler,
    enqueue_startup_sync_jobs,
    worker_loop,
)

configure_logging(settings.LOG_LEVEL)
init_sentry(settings.SENTRY_DSN, settings.ENVIRONMENT)
logger = logging.getLogger("brahmastra.http")


async def _run_startup_sync() -> None:
    """Safely enqueue initial partner, issue, and IMAP sync without blocking boot."""
    try:
        await enqueue_startup_sync_jobs()
    except Exception:
        logger.exception("startup_sync_enqueue_failed")


async def _run_startup_schema_and_prune() -> None:
    """Safely ensure opportunity track columns exist and purge legacy noise once on startup."""
    try:
        async with AsyncSessionLocal() as db:
            await ensure_opportunity_columns(db)
            summary = await run_fast_prune_noise(db)
        logger.info(
            "startup_noise_prune_completed",
            extra={
                "scanned": summary.scanned,
                "deleted_noise": summary.deleted_noise,
                "updated_tracks": summary.updated_tracks,
                "remaining": summary.remaining,
            },
        )
    except Exception:
        logger.exception("startup_noise_prune_failed")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Manage APScheduler, startup sync/prune, SKIP LOCKED worker, and DB lifecycle."""
    scheduler = None
    stop_event: asyncio.Event | None = None
    worker_task: asyncio.Task[None] | None = None
    startup_sync_task: asyncio.Task[None] | None = None
    startup_prune_task: asyncio.Task[None] | None = None

    if settings.ENVIRONMENT.lower() != "test":
        stop_event = asyncio.Event()
        scheduler = create_scheduler()
        scheduler.start()
        worker_task = asyncio.create_task(
            worker_loop(stop_event, poll_interval=3600.0)
        )
        startup_sync_task = asyncio.create_task(_run_startup_sync())
        startup_prune_task = asyncio.create_task(_run_startup_schema_and_prune())

    try:
        yield
    finally:
        if stop_event is not None:
            stop_event.set()
        for task in (startup_prune_task, startup_sync_task, worker_task):
            if task is not None:
                task.cancel()
                with suppress(asyncio.CancelledError):
                    await task
        if scheduler is not None:
            scheduler.shutdown(wait=False)
        await engine.dispose()


app = FastAPI(
    title="Project Brahmāstra: Engine A",
    version="0.1.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth_router, prefix="/api/v1")
app.include_router(opportunities_router, prefix="/api/v1")
app.include_router(outreach_router, prefix="/api/v1")
app.include_router(lifecycle_router, prefix="/api/v1")
app.include_router(analytics_router, prefix="/api/v1")
app.include_router(metrics_router, prefix="/api/v1")


@app.middleware("http")
async def request_correlation_middleware(
    request: Request,
    call_next,
) -> Response:
    """Attach correlation X-Request-ID header and emit structured JSON access log."""
    req_id = sanitize_request_id(request.headers.get("X-Request-ID")) or uuid.uuid4().hex
    token = request_id_ctx.set(req_id)
    started = time.perf_counter()
    try:
        response = await call_next(request)
    except Exception:
        duration_ms = round((time.perf_counter() - started) * 1000.0, 2)
        logger.exception(
            "http_request_error",
            extra={
                "method": request.method,
                "path": request.url.path,
                "status_code": 500,
                "duration_ms": duration_ms,
            },
        )
        request_id_ctx.reset(token)
        raise

    duration_ms = round((time.perf_counter() - started) * 1000.0, 2)
    response.headers["X-Request-ID"] = req_id
    logger.info(
        "http_request",
        extra={
            "method": request.method,
            "path": request.url.path,
            "status_code": response.status_code,
            "duration_ms": duration_ms,
        },
    )
    request_id_ctx.reset(token)
    return response


@app.get("/health")
async def lightweight_health_check() -> JSONResponse:
    """Return lightweight 200 OK JSON without touching Postgres (keeps Neon sleep-safe)."""
    return JSONResponse(
        status_code=status.HTTP_200_OK,
        content={"status": "ok", "service": "brahmastra-backend"},
    )


@app.get("/api/v1/health")
async def health_check(
    db: Annotated[AsyncSession, Depends(get_db)],
) -> JSONResponse:
    """Verify live PostgreSQL connectivity and pg_trgm extension availability."""
    try:
        await db.execute(text("SELECT 1"))
        result = await db.execute(
            text(
                "SELECT EXISTS ("
                "SELECT 1 FROM pg_extension WHERE extname = 'pg_trgm'"
                ")"
            )
        )
        pg_trgm_installed = bool(result.scalar())
    except Exception:
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={"status": "degraded", "db": "disconnected", "pg_trgm": False},
        )

    if not pg_trgm_installed:
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={"status": "degraded", "db": "connected", "pg_trgm": False},
        )

    return JSONResponse(
        status_code=status.HTTP_200_OK,
        content={"status": "ok", "db": "connected", "pg_trgm": True},
    )
