"""Two people clicking Assign at the same moment, on a real Postgres.

SQLite ignores row locks, so this only runs when a Postgres is given:
    TEST_POSTGRES_URL=postgresql+psycopg://user:pass@localhost:5432/test_db python -m pytest tests/test_alert_race.py
It drops and recreates every table in that database, so use an empty one, never your own.
"""

import os
import threading
import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app import main, models
from app.db import Base, get_db
from app.security import create_access_token, hash_password
from tests.test_sensors import flow

URL = os.environ.get("TEST_POSTGRES_URL")
pytestmark = pytest.mark.skipif(not URL, reason="set TEST_POSTGRES_URL to run this on Postgres")


def test_only_one_of_two_simultaneous_assigns_wins():
    engine = create_engine(URL)
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    Session = sessionmaker(engine)

    def override():
        with Session() as db:
            yield db

    main.app.dependency_overrides[get_db] = override
    try:
        with Session() as db:
            ws = models.Workspace(name="W", plan="subscribed")
            db.add(ws)
            db.flush()
            people = [
                models.User(workspace_id=ws.id, name=n, email=f"{n}@x.com", role="analyst",
                            password_hash=hash_password("password123"), email_verified=True)
                for n in ("Ana", "Bo")
            ]
            sensor = models.Sensor(workspace_id=ws.id, name="s", key_hash="k")
            db.add_all([*people, sensor])
            db.flush()
            alert_ids = []
            for _ in range(10):
                record = models.FlowRecord(flow_id=uuid.uuid4(), sensor_id=sensor.id, workspace_id=ws.id, data=flow())
                db.add(record)
                db.flush()
                alert = models.Alert(workspace_id=ws.id, flow_pk=record.id, severity="High", confidence=0.9,
                                     detection_type="Known attack", sensor_names=["s"])
                db.add(alert)
                db.flush()
                alert_ids.append(alert.id)
            db.commit()
            headers = [{"Authorization": f"Bearer {create_access_token(p)}"} for p in people]

        with TestClient(main.app) as first, TestClient(main.app) as second:
            for alert_id in alert_ids:
                codes = []
                start = threading.Barrier(2)

                def click(client, header):
                    start.wait()
                    codes.append(client.post(f"/api/alerts/{alert_id}/assign", json={}, headers=header).status_code)

                threads = [threading.Thread(target=click, args=(c, h)) for c, h in ((first, headers[0]), (second, headers[1]))]
                [t.start() for t in threads]
                [t.join() for t in threads]
                assert sorted(codes) == [200, 409], f"alert {alert_id}: {codes}"
    finally:
        main.app.dependency_overrides.pop(get_db, None)
        Base.metadata.drop_all(engine)
