"""Machine-to-machine AWS security event ingestion."""
from fastapi import APIRouter, Depends, Request

from app.core.limiter import limiter
from app.schemas.cloud_security import CloudEventBatch, CloudIngestResult
from app.api.security_events import require_ingest_key
from app.services.cloud_security import process_cloud_batch
from app.database.session import get_db
from sqlalchemy.orm import Session

router = APIRouter(prefix="/api/cloud-security", tags=["cloud-security"])


@router.post("/events", response_model=CloudIngestResult,
             dependencies=[Depends(require_ingest_key)])
@limiter.limit("300/minute")
def ingest_cloud_events(request: Request, batch: CloudEventBatch,
                        db: Session = Depends(get_db)):
    """Receive AWS EventBridge envelopes from a trusted relay (API Gateway/Lambda)."""
    return process_cloud_batch(db, batch.events, request)
