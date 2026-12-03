"""Sensors page API for the Workspace Owner and IT Administrator (UC-SU-07, UC-SU-27 to 29)."""

import hashlib
import secrets
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db import get_db
from app.models import FlowRecord, User
from app.models import Sensor as SensorRow
from app.routers.auth import as_utc
from app.schemas import Page, Role, Sensor, SensorCreate, SensorCreated, SensorRename, SensorStatus
from app.security import require_role

router = APIRouter(prefix="/api/sensors", tags=["sensors"])

OFFLINE_AFTER = timedelta(minutes=3)  # formats.md section 2
TRIAL_SENSOR_LIMIT = 1
KEY_PREFIX = "vgl_"  # makes a leaked key easy to spot in logs or code

can_manage = require_role(Role.owner, Role.it_admin)


def hash_key(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


def sensor_status(sensor: SensorRow, now: datetime) -> SensorStatus:
    # Worked out on each read instead of stored, so no background job is needed.
    last_seen = as_utc(sensor.last_seen)
    if last_seen and now - last_seen < OFFLINE_AFTER:
        return SensorStatus.online
    return SensorStatus.offline


def check_workspace_active(user: User) -> None:
    """UC-SU-28/29 precondition: the workspace has an active trial or subscription."""
    ws = user.workspace
    if ws is None:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Sensors belong to a customer workspace")
    trial_over = (
        ws.plan == "trial" and ws.trial_ends_at and as_utc(ws.trial_ends_at) < datetime.now(UTC)
    )
    if ws.plan == "read_only" or trial_over:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, "Your trial has ended. Subscribe to a plan to change sensors"
        )


def active_sensors(db: Session, workspace_id: int) -> list[SensorRow]:
    return list(
        db.scalars(
            select(SensorRow).where(
                SensorRow.workspace_id == workspace_id, SensorRow.deleted_at.is_(None)
            )
        )
    )


def get_own_sensor(db: Session, user: User, sensor_id: int) -> SensorRow:
    sensor = db.get(SensorRow, sensor_id)
    # Another workspace's sensor gets the same 404, so ids from other customers are not revealed.
    if sensor is None or sensor.deleted_at is not None or sensor.workspace_id != user.workspace_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Sensor not found")
    return sensor


def check_name_free(
    db: Session, workspace_id: int, name: str, sensor_id: int | None = None
) -> None:
    for other in active_sensors(db, workspace_id):
        if other.id != sensor_id and other.name.lower() == name.lower():
            raise HTTPException(
                status.HTTP_409_CONFLICT, "Another sensor in this workspace already has this name"
            )


def flows_last_hour(db: Session, sensor_ids: list[int], now: datetime) -> dict[int, int]:
    if not sensor_ids:
        return {}
    rows = db.execute(
        select(FlowRecord.sensor_id, func.count())
        .where(
            FlowRecord.sensor_id.in_(sensor_ids),
            FlowRecord.received_at >= now - timedelta(hours=1),
        )
        .group_by(FlowRecord.sensor_id)
    )
    return dict(rows.all())


def to_out(sensor: SensorRow, now: datetime, flow_count: int) -> Sensor:
    return Sensor(
        id=sensor.id,
        name=sensor.name,
        status=sensor_status(sensor, now),
        last_seen=as_utc(sensor.last_seen),
        flows_last_hour=flow_count,
        interface=sensor.interface,
        version=sensor.version,
        created_at=as_utc(sensor.created_at),
    )


@router.post("", status_code=status.HTTP_201_CREATED)
def connect_sensor(
    body: SensorCreate, user: User = Depends(can_manage), db: Session = Depends(get_db)
) -> SensorCreated:
    check_workspace_active(user)
    sensors = active_sensors(db, user.workspace_id)
    if user.workspace.plan == "trial" and len(sensors) >= TRIAL_SENSOR_LIMIT:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Trials are limited to 1 sensor")
    check_name_free(db, user.workspace_id, body.name)

    raw_key = KEY_PREFIX + secrets.token_urlsafe(32)
    sensor = SensorRow(workspace_id=user.workspace_id, name=body.name, key_hash=hash_key(raw_key))
    db.add(sensor)
    db.commit()
    # The raw key is returned this once only; after this the backend can only check it.
    return SensorCreated(id=sensor.id, name=sensor.name, sensor_key=raw_key)


@router.get("")
def list_sensors(user: User = Depends(can_manage), db: Session = Depends(get_db)) -> Page[Sensor]:
    now = datetime.now(UTC)
    sensors = active_sensors(db, user.workspace_id) if user.workspace_id else []
    counts = flows_last_hour(db, [s.id for s in sensors], now)
    out = [to_out(s, now, counts.get(s.id, 0)) for s in sensors]
    # UC-SU-27 2b: offline sensors at the top, then by name.
    out.sort(key=lambda s: (s.status != SensorStatus.offline, s.name.lower()))
    # A workspace has few sensors, so the page is always the whole list.
    return Page[Sensor](items=out, total=len(out))


@router.get("/{sensor_id}")
def get_sensor(
    sensor_id: int, user: User = Depends(can_manage), db: Session = Depends(get_db)
) -> Sensor:
    sensor = get_own_sensor(db, user, sensor_id)
    now = datetime.now(UTC)
    return to_out(sensor, now, flows_last_hour(db, [sensor.id], now).get(sensor.id, 0))


@router.patch("/{sensor_id}")
def rename_sensor(
    sensor_id: int,
    body: SensorRename,
    user: User = Depends(can_manage),
    db: Session = Depends(get_db),
) -> Sensor:
    check_workspace_active(user)
    sensor = get_own_sensor(db, user, sensor_id)
    check_name_free(db, user.workspace_id, body.name, sensor.id)
    sensor.name = body.name  # key, flows and alerts are untouched (UC-SU-28 step 7)
    db.commit()
    now = datetime.now(UTC)
    return to_out(sensor, now, flows_last_hour(db, [sensor.id], now).get(sensor.id, 0))


@router.delete("/{sensor_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_sensor(
    sensor_id: int, user: User = Depends(can_manage), db: Session = Depends(get_db)
) -> Response:
    check_workspace_active(user)
    sensor = get_own_sensor(db, user, sensor_id)
    sensor.deleted_at = datetime.now(UTC)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
