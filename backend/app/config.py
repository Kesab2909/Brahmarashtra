"""Application configuration via Pydantic BaseSettings."""

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

_ROOT_ENV_FILE = Path(__file__).resolve().parents[2] / ".env"


class Settings(BaseSettings):
    """Runtime configuration loaded from environment variables or root .env file."""

    model_config = SettingsConfigDict(
        env_file=(str(_ROOT_ENV_FILE), ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    DATABASE_URL: str = (
        "postgresql+asyncpg://brahmastra:brahmastra@localhost:55432/brahmastra"
    )
    GITHUB_TOKEN: str = ""
    GITHUB_TOKENS: str = ""
    MARKETPLACE_PROXY_URL: str = ""
    RESIDENTIAL_PROXY_URL: str = ""
    GEMINI_API_KEY: str = ""
    ANTHROPIC_API_KEY: str = ""
    OPERATOR_SECRET_KEY: str = "dev-secret-key-change-me"
    ENVIRONMENT: str = "local"

    # Marketplace IMAP Alert Ingestion (optional; local defaults disable IMAP polling)
    IMAP_HOST: str = ""
    IMAP_PORT: int = 993
    IMAP_USER: str = ""
    IMAP_PASSWORD: str = ""
    IMAP_FOLDER: str = "Brahmastra-Alerts"

    # Outbound Email Dispatch (optional; local dev uses MANUAL_DISPATCH_LOGGED)
    SMTP_HOST: str = ""
    SMTP_PORT: int = 587
    SMTP_USER: str = ""
    SMTP_PASSWORD: str = ""
    SMTP_FROM_EMAIL: str = ""
    RESEND_API_KEY: str = ""
    RESEND_FROM_EMAIL: str = ""

    # Cloudflare Access & CORS
    CLOUDFLARE_ACCESS_AUD: str = ""
    CLOUDFLARE_ACCESS_TEAM_DOMAIN: str = ""
    CORS_ORIGINS: list[str] = ["http://localhost:3000"]

    # Observability & Structured Logging
    SENTRY_DSN: str = ""
    LOG_LEVEL: str = "INFO"

    # ── Upstream OSS Halo PR Proof Links ─────────────────────────────────────
    # Paste comma-separated GitHub PR URLs once your first upstream security PRs
    # merge (e.g. in .env or Render env var). These are injected automatically
    # into outreach emails and SOW proof sections by outreach_agent.py and
    # brief_agent.py without any further code changes.
    #
    # Example .env entry:
    #   HALO_PROOF_URLS=https://github.com/org/repo/pull/42,https://github.com/org2/repo2/pull/7
    HALO_PROOF_URLS: list[str] = [
        # Placeholder — replace with real merged PR URLs once live:
        # "https://github.com/<org>/<repo>/pull/<number>",
    ]


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()


settings = get_settings()
