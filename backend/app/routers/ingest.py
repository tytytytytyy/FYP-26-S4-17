"""Endpoints the sensor agent calls. They use X-Sensor-Key instead of a user login (formats.md 1, 2)."""

from datetime import UTC, datetime

from fastapi import APIRouter, BackgroundTasks, Depends, Header, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.alerting import score_new_flows
from app.db import get_db
from app.models import FlowRecord, Sensor
from app.routers.sensors import hash_key
from app.schemas import MAX_FLOWS_PER_BATCH, FlowBatch, FlowBatchResult, Heartbeat

router = APIRouter(prefix="/api", tags=["sensor agent"])


def get_sensor_from_key(
    x_sensor_key: str | None = Header(None), db: Session = Depends(get_db)
) -> Sensor:
    sensor = None
    if x_sensor_key:
        sensor = db.scalar(select(Sensor).where(Sensor.key_hash == hash_key(x_sensor_key)))
    # Unknown and deleted (revoked) keys get the same answer (UC-SU-07 6a, UC-SU-29 4a).
    if sensor is None or sensor.deleted_at is not None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Unknown or revoked sensor key")
    return sensor


def check_batch_size(flow_count: int) -> None:
    if flow_count > MAX_FLOWS_PER_BATCH:
        raise HTTPException(
            status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            f"At most {MAX_FLOWS_PER_BATCH} flows per request",
        )


@router.post("/flows", status_code=status.HTTP_202_ACCEPTED)
def ingest_flows(
    batch: FlowBatch,
    background: BackgroundTasks,
    sensor: Sensor = Depends(get_sensor_from_key),
    db: Session = Depends(get_db),
) -> FlowBatchResult:
    check_batch_size(len(batch.flows))
    now = datetime.now(UTC)
    ids = [f.flow_id for f in batch.flows]
    already_stored = set(db.scalars(select(FlowRecord.flow_id).where(FlowRecord.flow_id.in_(ids))))

    new_rows = []
    seen = set(already_stored)
    for flow in batch.flows:
        if flow.flow_id in seen:
            continue  # resent after an outage, or repeated inside the same batch
        seen.add(flow.flow_id)
        new_rows.append(
            FlowRecord(
                flow_id=flow.flow_id,
                sensor_id=sensor.id,
                workspace_id=sensor.workspace_id,
                received_at=now,
                data=flow.model_dump(mode="json"),
            )
        )
    db.add_all(new_rows)
    sensor.last_seen = now  # flows prove the sensor is alive too (UC-SU-07 10a step 4)
    db.commit()
    # Score after the reply is sent, so the sensor gets its 202 fast (package D).
    if new_rows:
        background.add_task(score_new_flows, [row.id for row in new_rows])
    return FlowBatchResult(received=len(new_rows), duplicates=len(batch.flows) - len(new_rows))


@router.post("/sensors/heartbeat")
def heartbeat(
    beat: Heartbeat,
    sensor: Sensor = Depends(get_sensor_from_key),
    db: Session = Depends(get_db),
) -> dict:
    sensor.last_seen = datetime.now(UTC)
    sensor.version = beat.version
    if beat.interface:
        sensor.interface = beat.interface
    db.commit()
    return {"status": "ok"}
