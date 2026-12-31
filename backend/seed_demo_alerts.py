"""Adds demo alerts to YOUR workspace so you can try the alert pages without the ML models.

Run from the backend folder with the venv active (do not commit this file):

    python seed_demo_alerts.py you@example.com

It only ADDS rows (about 40 alerts in different states) and deletes nothing.
"""

import random
import sys
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from app import models
from app.db import SessionLocal

CATEGORIES = [
    ("SSH-Patator", "High", "Credential Access", "T1110 Brute Force"),
    ("FTP-Patator", "High", "Credential Access", "T1110 Brute Force"),
    ("PortScan", "Low", "Discovery", "T1046 Network Service Discovery"),
    ("DoS Hulk", "Critical", "Impact", "T1499 Endpoint Denial of Service"),
    ("Web Attack - Brute Force", "Medium", "Credential Access", "T1110 Brute Force"),
    (None, "Medium", None, None),  # an anomaly has no known category
]


def main(email: str) -> None:
    random.seed(7)
    now = datetime.now(UTC)
    with SessionLocal() as db:
        me = db.scalar(select(models.User).where(models.User.email == email.lower()))
        if me is None or me.workspace_id is None:
            sys.exit(f"No customer account with the email {email}")
        sensor = db.scalar(
            select(models.Sensor).where(
                models.Sensor.workspace_id == me.workspace_id, models.Sensor.deleted_at.is_(None)
            )
        )
        if sensor is None:
            sensor = models.Sensor(
                workspace_id=me.workspace_id, name="Demo sensor", key_hash=uuid.uuid4().hex * 2, last_seen=now
            )
            db.add(sensor)
            db.flush()

        def add(i, status="New", assignee=None, disposition=None, reason=None):
            cat, severity, tactic, technique = random.choice(CATEGORIES)
            flow = models.FlowRecord(
                flow_id=uuid.uuid4(), sensor_id=sensor.id, workspace_id=me.workspace_id,
                data={
                    "flow_id": str(uuid.uuid4()),
                    "src_ip": f"192.168.1.{random.randint(2, 250)}",
                    "dst_ip": f"10.0.0.{random.randint(2, 50)}",
                    "src_port": random.randint(1024, 65000),
                    "dst_port": random.choice([22, 80, 443, 21]),
                    "protocol": 6,
                    "start_time": (now - timedelta(minutes=i * 4)).isoformat(),
                    "duration_ms": random.uniform(50, 5000),
                    "total_bytes": random.randint(500, 900000),
                    "features": {},
                },
            )
            db.add(flow)
            db.flush()
            alert = models.Alert(
                workspace_id=me.workspace_id, flow_pk=flow.id, created_at=now - timedelta(minutes=i * 4),
                severity=severity, confidence=round(random.uniform(0.55, 0.99), 2),
                detection_type="Anomaly" if cat is None else "Known attack", attack_category=cat,
                mitre_tactic=tactic, mitre_technique=technique,
                explanation=[
                    {"feature": "Flow Duration", "impact": 0.42},
                    {"feature": "Fwd Packet Length Max", "impact": 0.31},
                    {"feature": "Bwd IAT Mean", "impact": -0.12},
                ],
                status=status, assigned_to_id=assignee.id if assignee else None,
                disposition=disposition, disposition_reason=reason,
                closed_at=(now - timedelta(minutes=i)) if disposition else None,
                closed_by_id=assignee.id if disposition and assignee else None,
                sensor_names=[sensor.name],
            )
            db.add(alert)
            db.flush()
            db.add(models.AlertEvent(alert_id=alert.id, user_id=None, action="Alert created", at=alert.created_at))
            if assignee:
                db.add(models.AlertEvent(alert_id=alert.id, user_id=assignee.id, action="Assigned to self"))
            if disposition:
                db.add(models.AlertEvent(alert_id=alert.id, user_id=assignee.id, action=f"Closed as {disposition}", note=reason))
            if status == "Escalated":
                # Waiting in the escalated queue, so nobody is assigned. `me` is who escalated it.
                db.add(models.AlertEvent(alert_id=alert.id, user_id=me.id, action="Assigned to self"))
                db.add(models.AlertEvent(alert_id=alert.id, user_id=me.id, action="Escalated to a Senior Analyst", note="Not sure if this is the backup job"))

        for i in range(28):
            add(i)
        for i in range(28, 31):
            add(i, "In Progress", me)
        for i in range(33, 35):
            add(i, "Escalated", None)
        closed = [
            ("True Positive", "Confirmed brute force from an external IP"),
            ("False Positive", "Scheduled vulnerability scan"),
            ("Benign Positive", "Admin used SSH for maintenance"),
        ]
        for n, (disposition, reason) in enumerate(closed):
            add(40 + n, "Closed", me, disposition, reason)
        db.commit()
    print("Added 40 demo alerts. Refresh the Alert Queue.")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Usage: python seed_demo_alerts.py you@example.com")
    main(sys.argv[1])
