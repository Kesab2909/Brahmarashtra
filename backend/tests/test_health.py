"""Health endpoint integration tests."""

import pytest
from httpx import ASGITransport, AsyncClient

from app.main import app


@pytest.mark.asyncio
async def test_health_endpoint_returns_ok_with_postgres_and_pg_trgm() -> None:
    """Verify GET /api/v1/health confirms live PostgreSQL and pg_trgm extension."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get("/api/v1/health")

    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "db": "connected",
        "pg_trgm": True,
    }
