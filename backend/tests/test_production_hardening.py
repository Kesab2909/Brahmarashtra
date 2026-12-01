"""Phase 12 tests: production hardening, loopback bindings, metrics, request ID & Sentry."""

import json
import logging
import sys
from collections.abc import AsyncGenerator
from pathlib import Path
from types import SimpleNamespace

import pytest
import pytest_asyncio
import yaml
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from app.config import settings
from app.db.models import JobQueue, JobStatus
from app.db.seed import seed_registry
from app.db.session import get_db
from app.main import app
from app.observability import JsonLogFormatter, init_sentry, request_id_ctx, scrub_sentry_event

_REPO_ROOT = Path(__file__).resolve().parents[2]


def _auth_headers() -> dict[str, str]:
    return {"X-Operator-Token": settings.OPERATOR_SECRET_KEY}


@pytest_asyncio.fixture
async def metrics_ctx() -> AsyncGenerator[tuple[AsyncClient, AsyncSession], None]:
    """Provide an HTTPX AsyncClient wired to a rolled-back transactional AsyncSession."""
    test_engine = create_async_engine(settings.DATABASE_URL, poolclass=NullPool)
    async with test_engine.connect() as conn:
        outer_tx = await conn.begin()
        async with AsyncSession(
            bind=conn,
            expire_on_commit=False,
            join_transaction_mode="create_savepoint",
        ) as session:
            await seed_registry(session)

            async def _override_get_db() -> AsyncGenerator[AsyncSession, None]:
                yield session

            app.dependency_overrides[get_db] = _override_get_db
            try:
                transport = ASGITransport(app=app)
                async with AsyncClient(
                    transport=transport, base_url="http://test"
                ) as client:
                    yield client, session
            finally:
                app.dependency_overrides.clear()
        await outer_tx.rollback()
    await test_engine.dispose()


def test_prod_compose_binds_loopback_only_and_dockerfiles_use_non_root() -> None:
    """Verify docker-compose.prod.yml binds 127.0.0.1 only and containers run non-root."""
    prod_compose = yaml.safe_load((_REPO_ROOT / "docker-compose.prod.yml").read_text("utf-8"))
    services = prod_compose["services"]
    assert set(services.keys()) == {"postgres", "backend", "frontend"}

    expected_ports = {
        "postgres": "127.0.0.1:5432:5432",
        "backend": "127.0.0.1:8000:8000",
        "frontend": "127.0.0.1:3000:3000",
    }
    for svc_name, expected_mapping in expected_ports.items():
        svc = services[svc_name]
        ports = svc.get("ports", [])
        assert ports == [expected_mapping]
        for mapping in ports:
            assert str(mapping).startswith("127.0.0.1:")
            assert "0.0.0.0" not in str(mapping)
        assert "healthcheck" in svc and svc["healthcheck"].get("test")
        assert svc["deploy"]["resources"]["limits"]["memory"]

    # Local dev Compose MUST preserve localhost:55432 for developer workflow.
    dev_compose = yaml.safe_load((_REPO_ROOT / "docker-compose.yml").read_text("utf-8"))
    assert "55432:5432" in dev_compose["services"]["postgres"]["ports"]

    backend_df = (_REPO_ROOT / "backend" / "Dockerfile").read_text("utf-8")
    assert "USER appuser" in backend_df
    assert "HEALTHCHECK" in backend_df
    assert "/api/v1/health" in backend_df
    assert "alembic upgrade head" in backend_df

    frontend_df = (_REPO_ROOT / "frontend" / "Dockerfile").read_text("utf-8")
    assert "USER nextjs" in frontend_df
    assert "HEALTHCHECK" in frontend_df
    assert "standalone" in frontend_df


@pytest.mark.asyncio
async def test_metrics_requires_auth_and_reports_accurate_job_queue_counts(
    metrics_ctx: tuple[AsyncClient, AsyncSession],
) -> None:
    """Verify /api/v1/metrics rejects unauthenticated calls and returns exact queue counts."""
    client, db = metrics_ctx

    unauth = await client.get("/api/v1/metrics")
    assert unauth.status_code == 401
    # Even 401 responses carry a correlation X-Request-ID header.
    assert unauth.headers.get("X-Request-ID")

    # Baseline counts inside this transaction
    baseline = await client.get("/api/v1/metrics", headers=_auth_headers())
    assert baseline.status_code == 200
    base_queue = baseline.json()["job_queue"]

    db.add_all(
        [
            JobQueue(job_type="crt_trust", payload={}, status=JobStatus.PENDING),
            JobQueue(job_type="github_intel", payload={}, status=JobStatus.PENDING),
            JobQueue(job_type="hiring_ats", payload={}, status=JobStatus.RUNNING),
            JobQueue(
                job_type="marketplace_imap",
                payload={},
                status=JobStatus.DEAD_LETTER,
                last_error="test dead letter",
            ),
        ]
    )
    await db.flush()

    resp = await client.get("/api/v1/metrics", headers=_auth_headers())
    assert resp.status_code == 200
    data = resp.json()

    assert data["status"] == "ok"
    assert isinstance(data["uptime_seconds"], float) and data["uptime_seconds"] >= 0.0
    assert data["db_pool"]["pool_class"]
    assert data["job_queue"]["PENDING"] == base_queue["PENDING"] + 2
    assert data["job_queue"]["RUNNING"] == base_queue["RUNNING"] + 1
    assert data["job_queue"]["DEAD_LETTER"] == base_queue["DEAD_LETTER"] + 1
    assert data["job_queue"]["total"] == base_queue["total"] + 4
    assert data["connector_runs_24h"]["active_sources"] >= 5


@pytest.mark.asyncio
async def test_request_id_echo_json_logging_and_sentry_guard(
    metrics_ctx: tuple[AsyncClient, AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify X-Request-ID correlation, JSON log formatting, and blank SENTRY_DSN skip."""
    client, _db = metrics_ctx

    # Generated X-Request-ID when omitted
    res_auto = await client.get("/api/v1/health")
    assert res_auto.status_code == 200
    assert len(res_auto.headers.get("X-Request-ID", "")) >= 16

    # Valid X-Request-ID echoed cleanly
    custom_id = "req-phase12-trace-001"
    res_echo = await client.get("/api/v1/health", headers={"X-Request-ID": custom_id})
    assert res_echo.status_code == 200
    assert res_echo.headers.get("X-Request-ID") == custom_id

    # Structured JSON log formatting includes request_id
    formatter = JsonLogFormatter()
    token = request_id_ctx.set(custom_id)
    try:
        record = logging.LogRecord(
            name="brahmastra.test",
            level=logging.INFO,
            pathname=__file__,
            lineno=1,
            msg="phase12_probe",
            args=(),
            exc_info=None,
        )
        record.status_code = 200
        parsed = json.loads(formatter.format(record))
    finally:
        request_id_ctx.reset(token)

    assert parsed["message"] == "phase12_probe"
    assert parsed["request_id"] == custom_id
    assert parsed["status_code"] == 200

    # Blank SENTRY_DSN safely skips initialization without calling sentry_sdk.init
    init_calls: list[dict] = []
    fake_sentry = SimpleNamespace(init=lambda **kwargs: init_calls.append(kwargs))
    monkeypatch.setitem(sys.modules, "sentry_sdk", fake_sentry)

    assert init_sentry(dsn="") is False
    assert init_sentry(dsn="   ") is False
    assert init_calls == []

    # Non-empty DSN initializes with before_send scrubber & send_default_pii=False
    assert init_sentry(dsn="https://public@example.ingest.sentry.io/1", environment="prod") is True
    assert len(init_calls) == 1
    assert init_calls[0]["send_default_pii"] is False

    scrubbed = scrub_sentry_event(
        {
            "request": {
                "headers": {
                    "Authorization": "Bearer secret-jwt",
                    "X-Operator-Token": "top-secret-key",
                    "Cookie": "brahmastra_session=abc",
                    "X-Request-ID": custom_id,
                },
                "cookies": {"brahmastra_session": "abc"},
            }
        }
    )
    assert scrubbed["request"]["headers"]["Authorization"] == "[Filtered]"
    assert scrubbed["request"]["headers"]["X-Operator-Token"] == "[Filtered]"
    assert scrubbed["request"]["headers"]["Cookie"] == "[Filtered]"
    assert scrubbed["request"]["headers"]["X-Request-ID"] == custom_id
    assert scrubbed["request"]["cookies"] == "[Filtered]"
