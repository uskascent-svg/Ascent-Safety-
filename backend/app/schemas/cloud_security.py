"""Validated AWS EventBridge envelope accepted by the cloud security ingestion route."""
import json
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator


class CloudEventBatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    events: list[dict[str, Any]] = Field(min_length=1, max_length=250)


class CloudIngestResult(BaseModel):
    received: int
    normalized: int
    skipped: int
    created: int
    duplicates: int
