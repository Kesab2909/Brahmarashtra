"""Operator authentication dependencies, session cookie helpers, and auth routes."""

import base64
import hashlib
import hmac
import json
import time
from typing import Annotated

import httpx
from fastapi import APIRouter, Cookie, Depends, Header, HTTPException, Response, status
from pydantic import BaseModel, Field

from app.ai.brief_agent import BriefAgent
from app.ai.outreach_agent import OutreachAgent
from app.config import settings

OPERATOR_COOKIE_NAME = "brahmastra_session"
_SESSION_TTL_SECONDS = 86400

auth_router = APIRouter(prefix="/auth", tags=["auth"])


class LoginRequest(BaseModel):
    """Credentials payload for single-operator dashboard login."""

    token: str = Field(..., min_length=1)


def sign_session_cookie(secret: str, *, ttl_seconds: int = _SESSION_TTL_SECONDS) -> str:
    """Create an HMAC-SHA256 signed session cookie value with expiration."""
    exp = int(time.time()) + ttl_seconds
    payload_b64 = base64.urlsafe_b64encode(f"operator:{exp}".encode()).decode("ascii")
    sig = hmac.new(
        secret.encode("utf-8"),
        payload_b64.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()
    return f"{payload_b64}.{sig}"


def verify_session_cookie(cookie_value: str | None, secret: str) -> bool:
    """Verify HMAC signature and expiration of the operator session cookie."""
    if not cookie_value or not secret or "." not in cookie_value:
        return False
    payload_b64, sig = cookie_value.rsplit(".", 1)
    expected_sig = hmac.new(
        secret.encode("utf-8"),
        payload_b64.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(sig, expected_sig):
        return False
    try:
        decoded = base64.urlsafe_b64decode(payload_b64.encode("ascii")).decode("utf-8")
        role, exp_str = decoded.split(":", 1)
        if role != "operator":
            return False
        return int(exp_str) > int(time.time())
    except Exception:
        return False


def _decode_jwt_claims_unverified(token: str) -> dict | None:
    """Decode JWT payload segment without trusting claims before verification."""
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        padded = parts[1] + "=" * (-len(parts[1]) % 4)
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        claims = json.loads(raw.decode("utf-8"))
        return claims if isinstance(claims, dict) else None
    except Exception:
        return None


async def verify_cloudflare_access_jwt(token: str | None) -> bool:
    """Verify Cloudflare Access JWT assertion against configured team domain & aud."""
    if (
        not token
        or not settings.CLOUDFLARE_ACCESS_AUD
        or not settings.CLOUDFLARE_ACCESS_TEAM_DOMAIN
    ):
        return False

    claims = _decode_jwt_claims_unverified(token)
    if claims is None:
        return False
    aud = claims.get("aud")
    aud_list = aud if isinstance(aud, list) else [aud]
    if settings.CLOUDFLARE_ACCESS_AUD not in aud_list:
        return False
    exp = claims.get("exp")
    if not isinstance(exp, (int, float)) or exp <= time.time():
        return False

    team_domain = settings.CLOUDFLARE_ACCESS_TEAM_DOMAIN.rstrip("/")
    identity_url = f"https://{team_domain}/cdn-cgi/access/get-identity"
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.get(
                identity_url,
                headers={"Cf-Access-Jwt-Assertion": token},
            )
        return resp.status_code == 200
    except httpx.HTTPError:
        return False


async def require_operator(
    x_operator_token: Annotated[str | None, Header(alias="X-Operator-Token")] = None,
    brahmastra_session: Annotated[str | None, Cookie(alias=OPERATOR_COOKIE_NAME)] = None,
    cf_access_jwt: Annotated[str | None, Header(alias="Cf-Access-Jwt-Assertion")] = None,
) -> str:
    """Enforce single-operator auth via token header, signed cookie, or CF Access JWT."""
    secret = settings.OPERATOR_SECRET_KEY
    if (
        secret
        and x_operator_token
        and hmac.compare_digest(x_operator_token, secret)
    ):
        return "operator:token"

    if verify_session_cookie(brahmastra_session, secret):
        return "operator:session"

    if await verify_cloudflare_access_jwt(cf_access_jwt):
        return "operator:cloudflare"

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Operator authentication required",
    )


def get_outreach_agent() -> OutreachAgent:
    """Dependency returning the OutreachAgent (overridable in tests)."""
    return OutreachAgent()


def get_brief_agent() -> BriefAgent:
    """Dependency returning the BriefAgent (overridable in tests)."""
    return BriefAgent()


@auth_router.post("/login")
async def operator_login(body: LoginRequest, response: Response) -> dict[str, str]:
    """Validate OPERATOR_SECRET_KEY and issue an HTTP-only signed session cookie."""
    secret = settings.OPERATOR_SECRET_KEY
    if not secret or not hmac.compare_digest(body.token, secret):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid operator credentials",
        )

    cookie_val = sign_session_cookie(secret)
    response.set_cookie(
        key=OPERATOR_COOKIE_NAME,
        value=cookie_val,
        httponly=True,
        samesite="lax",
        secure=(settings.ENVIRONMENT.lower() == "production"),
        max_age=_SESSION_TTL_SECONDS,
        path="/",
    )
    return {"status": "authenticated"}


@auth_router.post("/logout")
async def operator_logout(response: Response) -> dict[str, str]:
    """Clear the operator session cookie."""
    response.delete_cookie(key=OPERATOR_COOKIE_NAME, path="/")
    return {"status": "logged_out"}


OperatorIdentity = Annotated[str, Depends(require_operator)]
