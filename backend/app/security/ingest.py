"""Shared machine-to-machine ingestion authentication."""
import hmac

from fastapi import Header, HTTPException, status

from app.core.config import get_settings


def require_ingest_key(x_ingest_key: str | None = Header(default=None)) -> None:
    expected = get_settings().ingest_api_key
    if not expected:
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE, "Event ingestion is not enabled"
        )
    if not x_ingest_key or not hmac.compare_digest(x_ingest_key, expected):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid ingest key")
