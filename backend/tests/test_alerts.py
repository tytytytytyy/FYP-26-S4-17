# ruff: noqa: F811  (the client fixture is shared from test_sensors, as test_model_performance does)
import time
from dataclasses import dataclass

import pytest
from starlette.websockets import WebSocketDisconnect

from app import alerting, main, models
from app.security import create_access_token, hash_password
from tests.test_sensors import TestingSession, client, connect, flow, make_user  # noqa: F401

real_get_scorer = alerting.get_scorer  # the autouse fixture below swaps the module's copy


@dataclass
class FakeDetection:
    detection_type: str
    attack_category: str | None
    confidence: float
    severity: str


class FakeScorer:
    """Stands in for Khalis's AlertScorer. The flow's "x" feature decides what it finds."""

    def __init__(self):
        self.thresholds = []

    def score_features(self, features, threshold):
        self.thresholds.append(threshold)
        out = []
        for x in features["x"]:
            if x == 1:
                out.append(FakeDetection("Known attack", "SSH-Patator", 0.95, "High"))
            elif x == 2:
                out.append(FakeDetection("Anomaly", None, 0.7, "Medium"))
            elif x == 3:
                out.append(FakeDetection("Known attack", "PortScan", 0.8, "Low"))
            else:
                out.append(None)
        return out


@pytest.fixture(autouse=True)
def fake_scoring(monkeypatch):
    scorer = FakeScorer()
    monkeypatch.setattr(alerting, "get_scorer", lambda: scorer)
    monkeypatch.setattr(alerting, "session_factory", TestingSession)
    return scorer


def send(client, key, *xs, **flow_fields):
    flows = []
    for x in xs:
        f = flow()
        f["features"] = {"x": x}
        f.update(flow_fields)
        flows.append(f)
    r = client.post("/api/flows", json={"flows": flows}, headers={"X-Sensor-Key": key})
    assert r.status_code == 202, r.text
    return flows


def setup_workspace(client, role="analyst"):
    """An owner with a connected sensor, plus an analyst in the same workspace."""
    owner, workspace_id = make_user(role="owner", plan="subscribed", email="owner@a.com")
    key = connect(client, owner)["sensor_key"]
    analyst = add_user(workspace_id, role, "analyst@a.com")
    return owner, analyst, key, workspace_id


def add_user(workspace_id, role, email, name="Ana"):
    with TestingSession() as db:
        user = models.User(
            workspace_id=workspace_id, name=name, email=email,
            password_hash=hash_password("password123"), role=role, email_verified=True,
        )
        db.add(user)
        db.commit()
        return {"Authorization": f"Bearer {create_access_token(user)}"}


def alerts(client, headers, **params):
    r = client.get("/api/alerts", params=params, headers=headers)
    assert r.status_code == 200, r.text
    return r.json()


# ---------- Alert storage ----------


def test_attack_and_anomaly_flows_become_alerts_and_normal_ones_do_not(client):
    owner, analyst, key, _ = setup_workspace(client)
    send(client, key, 0, 1, 2)
    body = alerts(client, analyst)
    assert body["total"] == 2
    by_type = {a["detection_type"]: a for a in body["items"]}
    known = by_type["Known attack"]
    assert known["attack_category"] == "SSH-Patator"
    assert known["mitre"] == {"tactic": "Credential Access", "technique": "T1110 Brute Force"}
    assert known["severity"] == "High"
    assert known["status"] == "New"
    assert known["assigned_to"] is None
    assert known["sensors"] == ["Office gateway"]
    assert known["flow"]["dst_port"] == 22
    assert known["explanation"] is None
    anomaly = by_type["Anomaly"]
    assert anomaly["attack_category"] is None and anomaly["mitre"] is None


def test_resent_flows_do_not_raise_a_second_alert(client):
    owner, analyst, key, _ = setup_workspace(client)
    flows = send(client, key, 1)
    client.post("/api/flows", json={"flows": flows}, headers={"X-Sensor-Key": key})
    assert alerts(client, analyst)["total"] == 1


def test_scoring_uses_the_workspace_threshold(client, fake_scoring):
    owner, analyst, key, workspace_id = setup_workspace(client)
    with TestingSession() as db:
        db.get(models.Workspace, workspace_id).min_confidence = 0.8
        db.commit()
    send(client, key, 1)
    assert fake_scoring.thresholds == [0.8]


def test_flows_are_still_accepted_when_no_model_is_trained(client, monkeypatch):
    monkeypatch.setattr(alerting, "get_scorer", lambda: None)
    owner, analyst, key, _ = setup_workspace(client)
    send(client, key, 1)
    assert alerts(client, analyst)["total"] == 0


def test_a_scoring_error_does_not_break_ingest(client, fake_scoring, monkeypatch):
    def boom(features, threshold):
        raise RuntimeError("bad features")

    monkeypatch.setattr(fake_scoring, "score_features", boom)
    owner, analyst, key, _ = setup_workspace(client)
    send(client, key, 1)
    assert alerts(client, analyst)["total"] == 0


def test_alert_history_starts_with_alert_created(client):
    owner, analyst, key, _ = setup_workspace(client)
    send(client, key, 1)
    alert_id = alerts(client, analyst)["items"][0]["id"]
    history = client.get(f"/api/alerts/{alert_id}/history", headers=analyst).json()
    assert [h["action"] for h in history] == ["Alert created"]
    assert history[0]["user"] is None


# ---------- Queue: filter, search, sort, paging ----------


def test_filter_search_sort_and_paging(client):
    owner, analyst, key, _ = setup_workspace(client)
    send(client, key, 1, 2, 3)
    assert alerts(client, analyst, severity="Low")["total"] == 1
    assert alerts(client, analyst, detection_type="Anomaly")["total"] == 1
    assert alerts(client, analyst, q="portscan")["items"][0]["attack_category"] == "PortScan"
    assert alerts(client, analyst, q="10.0.0.9")["total"] == 3
    assert alerts(client, analyst, q="nothing-like-this")["total"] == 0
    severities = [a["severity"] for a in alerts(client, analyst, sort="-severity")["items"]]
    assert severities == ["High", "Medium", "Low"]
    confidences = [a["confidence"] for a in alerts(client, analyst, sort="confidence")["items"]]
    assert confidences == sorted(confidences)
    page = alerts(client, analyst, page=2, page_size=2)
    assert page["total"] == 3 and len(page["items"]) == 1
    assert client.get("/api/alerts?sort=bogus", headers=analyst).status_code == 422


def test_filter_by_status_only_shows_escalated(client):
    owner, analyst, key, _ = setup_workspace(client)
    send(client, key, 1, 2)
    first = alerts(client, analyst)["items"][0]["id"]
    client.post(f"/api/alerts/{first}/escalate", json={"reason": "Looks real"}, headers=analyst)
    only = alerts(client, owner, status="Escalated")
    assert [a["id"] for a in only["items"]] == [first]


def test_other_workspaces_alerts_are_hidden(client):
    owner, analyst, key, _ = setup_workspace(client)
    send(client, key, 1)
    alert_id = alerts(client, analyst)["items"][0]["id"]
    other, _ = make_user(role="analyst", plan="subscribed", email="spy@b.com")
    assert alerts(client, other)["total"] == 0
    assert client.get(f"/api/alerts/{alert_id}", headers=other).status_code == 404
    assert client.post(f"/api/alerts/{alert_id}/assign", json={}, headers=other).status_code == 404


def test_roles_and_login(client):
    owner, analyst, key, workspace_id = setup_workspace(client)
    ml = add_user(workspace_id, "ml_engineer", "ml@a.com")
    assert client.get("/api/alerts", headers=ml).status_code == 403
    assert client.get("/api/alerts").status_code == 401


# ---------- Triage ----------


def one_alert(client):
    owner, analyst, key, workspace_id = setup_workspace(client)
    send(client, key, 1)
    return analyst, workspace_id, alerts(client, analyst)["items"][0]["id"]


def test_assign_to_self_moves_new_to_in_progress(client):
    analyst, _, alert_id = one_alert(client)
    r = client.post(f"/api/alerts/{alert_id}/assign", json={}, headers=analyst)
    assert r.status_code == 200
    assert r.json()["status"] == "In Progress"
    assert r.json()["assigned_to"]["name"] == "Ana"
    # No body at all means the same thing.
    assert client.post(f"/api/alerts/{alert_id}/assign", headers=analyst).status_code == 200


def test_someone_elses_alert_cannot_be_taken_or_changed(client):
    analyst, workspace_id, alert_id = one_alert(client)
    client.post(f"/api/alerts/{alert_id}/assign", json={}, headers=analyst)
    colleague = add_user(workspace_id, "analyst", "bo@a.com", name="Bo")
    r = client.post(f"/api/alerts/{alert_id}/assign", json={}, headers=colleague)
    assert r.status_code == 409 and "Ana" in r.json()["detail"]
    r = client.patch(f"/api/alerts/{alert_id}/status", json={"status": "On Hold"}, headers=colleague)
    assert r.status_code == 409
    r = client.post(
        f"/api/alerts/{alert_id}/close",
        json={"disposition": "False Positive", "reason": "x"},
        headers=colleague,
    )
    assert r.status_code == 409


def test_assigning_to_another_user_is_not_built_yet(client):
    analyst, _, alert_id = one_alert(client)
    r = client.post(f"/api/alerts/{alert_id}/assign", json={"user_id": 999}, headers=analyst)
    assert r.status_code == 501


def test_put_on_hold_with_a_note_and_resume(client):
    analyst, _, alert_id = one_alert(client)
    r = client.patch(
        f"/api/alerts/{alert_id}/status",
        json={"status": "On Hold", "note": "Waiting for the server owner"},
        headers=analyst,
    )
    assert r.status_code == 200 and r.json()["status"] == "On Hold"
    r = client.patch(f"/api/alerts/{alert_id}/status", json={"status": "In Progress"}, headers=analyst)
    assert r.json()["status"] == "In Progress"
    history = client.get(f"/api/alerts/{alert_id}/history", headers=analyst).json()
    assert history[1]["note"] == "Waiting for the server owner"
    assert history[1]["user"]["name"] == "Ana"


def test_status_endpoint_refuses_closed_and_escalated(client):
    analyst, _, alert_id = one_alert(client)
    for bad in ("Closed", "Escalated", "New"):
        r = client.patch(f"/api/alerts/{alert_id}/status", json={"status": bad}, headers=analyst)
        assert r.status_code == 422


def test_close_needs_a_reason_and_saves_the_label(client):
    analyst, _, alert_id = one_alert(client)
    body = {"disposition": "False Positive", "reason": "Scheduled vulnerability scan"}
    assert client.post(
        f"/api/alerts/{alert_id}/close", json={"disposition": "False Positive"}, headers=analyst
    ).status_code == 422
    assert client.post(
        f"/api/alerts/{alert_id}/close", json={**body, "reason": ""}, headers=analyst
    ).status_code == 422
    assert client.post(
        f"/api/alerts/{alert_id}/close", json={**body, "disposition": "Maybe"}, headers=analyst
    ).status_code == 422
    r = client.post(f"/api/alerts/{alert_id}/close", json=body, headers=analyst)
    assert r.status_code == 200
    closed = r.json()
    assert closed["status"] == "Closed"
    assert closed["disposition"] == "False Positive"
    assert closed["disposition_reason"] == "Scheduled vulnerability scan"
    assert closed["closed_at"] is not None
    with TestingSession() as db:
        assert db.get(models.Alert, alert_id).disposition == "False Positive"
    # A closed alert cannot be changed again.
    assert client.post(f"/api/alerts/{alert_id}/close", json=body, headers=analyst).status_code == 409
    assert client.post(f"/api/alerts/{alert_id}/assign", json={}, headers=analyst).status_code == 409
    assert client.post(
        f"/api/alerts/{alert_id}/escalate", json={"reason": "x"}, headers=analyst
    ).status_code == 409


def test_triage_history_lists_only_my_closed_alerts(client):
    owner, analyst, key, workspace_id = setup_workspace(client)
    send(client, key, 1, 2, 3)
    ids = [a["id"] for a in alerts(client, analyst, sort="created_at")["items"]]
    for alert_id, disposition in zip(ids[:2], ("True Positive", "Benign Positive")):
        client.post(
            f"/api/alerts/{alert_id}/close",
            json={"disposition": disposition, "reason": "checked"},
            headers=analyst,
        )
    mine = client.get("/api/me/triage-history", headers=analyst).json()
    assert mine["total"] == 2
    assert {a["disposition"] for a in mine["items"]} == {"True Positive", "Benign Positive"}
    assert all(a["disposition_reason"] == "checked" for a in mine["items"])
    assert client.get("/api/me/triage-history", headers=owner).json()["total"] == 0


def test_escalate_needs_a_reason_and_records_it(client):
    analyst, _, alert_id = one_alert(client)
    assert client.post(f"/api/alerts/{alert_id}/escalate", json={}, headers=analyst).status_code == 422
    r = client.post(f"/api/alerts/{alert_id}/escalate", json={"reason": "Lateral movement"}, headers=analyst)
    assert r.json()["status"] == "Escalated"
    again = client.post(f"/api/alerts/{alert_id}/escalate", json={"reason": "x"}, headers=analyst)
    assert again.status_code == 409
    history = client.get(f"/api/alerts/{alert_id}/history", headers=analyst).json()
    assert history[-1]["action"] == "Escalated to a Senior Analyst"
    assert history[-1]["note"] == "Lateral movement"


def test_senior_analyst_can_take_over_and_close_an_escalated_alert(client):
    analyst, workspace_id, alert_id = one_alert(client)
    client.post(f"/api/alerts/{alert_id}/assign", json={}, headers=analyst)
    client.post(f"/api/alerts/{alert_id}/escalate", json={"reason": "Not sure"}, headers=analyst)
    senior = add_user(workspace_id, "senior_analyst", "sam@a.com", name="Sam")
    r = client.post(
        f"/api/alerts/{alert_id}/close",
        json={"disposition": "False Positive", "reason": "Backup job"},
        headers=senior,
    )
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "Closed" and r.json()["assigned_to"]["name"] == "Sam"
    history = client.get(f"/api/alerts/{alert_id}/history", headers=senior).json()
    assert "Took over escalated alert" in [h["action"] for h in history]
    assert client.get("/api/me/triage-history", headers=senior).json()["total"] == 1


def test_soc_manager_can_take_over_an_escalated_alert(client):
    analyst, workspace_id, alert_id = one_alert(client)
    client.post(f"/api/alerts/{alert_id}/assign", json={}, headers=analyst)
    client.post(f"/api/alerts/{alert_id}/escalate", json={"reason": "Not sure"}, headers=analyst)
    manager = add_user(workspace_id, "soc_manager", "sophie@a.com", name="Sophie")
    r = client.post(f"/api/alerts/{alert_id}/assign", json={}, headers=manager)
    assert r.status_code == 200 and r.json()["assigned_to"]["name"] == "Sophie"


def test_only_reviewers_can_take_over_and_only_escalated_alerts(client):
    analyst, workspace_id, alert_id = one_alert(client)
    client.post(f"/api/alerts/{alert_id}/assign", json={}, headers=analyst)
    senior = add_user(workspace_id, "senior_analyst", "sam@a.com", name="Sam")
    colleague = add_user(workspace_id, "analyst", "bo@a.com", name="Bo")
    close = {"disposition": "False Positive", "reason": "x"}
    # Not escalated yet: even a Senior Analyst cannot touch someone else's alert.
    assert client.post(f"/api/alerts/{alert_id}/close", json=close, headers=senior).status_code == 409
    client.post(f"/api/alerts/{alert_id}/escalate", json={"reason": "Not sure"}, headers=analyst)
    # Escalated: another analyst still cannot.
    assert client.post(f"/api/alerts/{alert_id}/close", json=close, headers=colleague).status_code == 409
    assert client.post(f"/api/alerts/{alert_id}/close", json=close, headers=senior).status_code == 200


def test_only_analysts_can_escalate(client):
    # Senior Analysts, SOC Managers and Owners are who escalations go to,
    # so they close the alert themselves instead of escalating it.
    owner, analyst, key, workspace_id = setup_workspace(client)
    send(client, key, 1, 2, 3)
    first, second, third = [a["id"] for a in alerts(client, analyst)["items"]]
    manager = add_user(workspace_id, "soc_manager", "sophie@a.com", name="Sophie")
    senior = add_user(workspace_id, "senior_analyst", "sam@a.com", name="Sam")
    reason = {"reason": "Not sure"}
    # The analyst escalates. The manager takes it over by putting it on hold,
    # then must not be able to send it back up.
    client.post(f"/api/alerts/{first}/assign", json={}, headers=analyst)
    assert client.post(f"/api/alerts/{first}/escalate", json=reason, headers=analyst).status_code == 200
    r = client.patch(f"/api/alerts/{first}/status", json={"status": "On Hold"}, headers=manager)
    assert r.status_code == 200, r.text
    assert client.post(f"/api/alerts/{first}/escalate", json=reason, headers=manager).status_code == 403
    # A reviewer's own alerts cannot be escalated either.
    for alert_id, reviewer in ((second, senior), (third, owner)):
        client.post(f"/api/alerts/{alert_id}/assign", json={}, headers=reviewer)
        r = client.post(f"/api/alerts/{alert_id}/escalate", json=reason, headers=reviewer)
        assert r.status_code == 403


# ---------- Live push (WebSocket) ----------


def token_of(headers):
    return headers["Authorization"].split()[1]


def test_websocket_needs_a_valid_token(client):
    from starlette.websockets import WebSocketDisconnect

    for url in ("/ws/alerts", "/ws/alerts?token=garbage"):
        with pytest.raises(WebSocketDisconnect) as closed:
            with client.websocket_connect(url):
                pass
        assert closed.value.code == 4401


def test_new_alert_is_pushed_to_the_workspace_only(client):
    owner, analyst, key, _ = setup_workspace(client)
    outsider = make_user(role="owner", plan="subscribed", email="out@b.com")[0]
    outsider_key = connect(client, outsider, "Other site")["sensor_key"]
    with client.websocket_connect(f"/ws/alerts?token={token_of(analyst)}") as mine, \
         client.websocket_connect(f"/ws/alerts?token={token_of(outsider)}") as theirs:
        send(client, key, 1)
        message = mine.receive_json()
        assert message["type"] == "alert.created"
        assert message["data"]["attack_category"] == "SSH-Patator"
        assert message["data"]["status"] == "New"
        # The other workspace's first message is its own alert, so it never saw ours.
        send(client, outsider_key, 3)
        own = theirs.receive_json()
        assert own["data"]["attack_category"] == "PortScan"
        assert own["data"]["sensors"] == ["Other site"]


def test_triage_actions_are_pushed_as_alert_updated(client):
    owner, analyst, key, _ = setup_workspace(client)
    send(client, key, 1)
    alert_id = alerts(client, analyst)["items"][0]["id"]
    with client.websocket_connect(f"/ws/alerts?token={token_of(owner)}") as ws:
        client.post(f"/api/alerts/{alert_id}/assign", json={}, headers=analyst)
        message = ws.receive_json()
        assert message["type"] == "alert.updated"
        assert message["data"]["id"] == alert_id
        assert message["data"]["status"] == "In Progress"
        assert message["data"]["assigned_to"]["name"] == "Ana"
        client.post(
            f"/api/alerts/{alert_id}/close",
            json={"disposition": "True Positive", "reason": "Confirmed"},
            headers=analyst,
        )
        closed = ws.receive_json()
        assert closed["data"]["status"] == "Closed"
        assert closed["data"]["disposition"] == "True Positive"


# ---------- Model reload (a retrain replaces the files in ml/models) ----------


def test_scorer_is_reloaded_when_the_model_files_change(tmp_path, monkeypatch):
    import os

    from app.config import settings

    monkeypatch.setattr(settings, "ml_models_dir", str(tmp_path))
    monkeypatch.setattr(alerting, "_scorer", None)
    monkeypatch.setattr(alerting, "_loaded_version", alerting._UNSET)
    loads = []
    monkeypatch.setattr(alerting, "_load_scorer", lambda d: loads.append(d) or f"scorer {len(loads)}")

    # No model files yet: no scorer, and asking again does not retry the load.
    assert real_get_scorer() is None
    assert real_get_scorer() is None
    assert loads == []

    # The models appear (first training run): they are picked up without a restart.
    classifier, detector = tmp_path / "classifier.joblib", tmp_path / "anomaly_detector.joblib"
    classifier.write_bytes(b"v1")
    detector.write_bytes(b"v1")
    assert real_get_scorer() == "scorer 1"
    assert real_get_scorer() == "scorer 1"  # unchanged files: no second load
    assert len(loads) == 1

    # A retrain rewrites a file: the next call loads the new model.
    classifier.write_bytes(b"v2 bigger")
    os.utime(classifier, ns=(10**18, 10**18))
    assert real_get_scorer() == "scorer 2"
    assert len(loads) == 2


def test_a_broken_model_file_is_not_retried_until_it_changes(tmp_path, monkeypatch):
    from app.config import settings

    monkeypatch.setattr(settings, "ml_models_dir", str(tmp_path))
    monkeypatch.setattr(alerting, "_scorer", None)
    monkeypatch.setattr(alerting, "_loaded_version", alerting._UNSET)
    attempts = []

    def broken(models_dir):
        attempts.append(1)
        raise ValueError("not a model")

    monkeypatch.setattr(alerting, "_load_scorer", broken)
    (tmp_path / "classifier.joblib").write_bytes(b"junk")
    (tmp_path / "anomaly_detector.joblib").write_bytes(b"junk")
    assert real_get_scorer() is None
    assert real_get_scorer() is None
    assert len(attempts) == 1


# ---------- Escalation must wait for a reviewer (UC-SU-35) ----------


def escalated_alert(client):
    owner, analyst, key, workspace_id = setup_workspace(client)
    send(client, key, 1)
    alert_id = alerts(client, analyst)["items"][0]["id"]
    client.post(f"/api/alerts/{alert_id}/assign", json={}, headers=analyst)
    r = client.post(f"/api/alerts/{alert_id}/escalate", json={"reason": "not sure"}, headers=analyst)
    assert r.status_code == 200
    return analyst, workspace_id, alert_id


def test_analyst_cannot_take_back_their_own_escalation(client):
    analyst, _, alert_id = escalated_alert(client)
    for status in ("In Progress", "On Hold"):
        body = {"status": status, "note": "never mind"}
        r = client.patch(f"/api/alerts/{alert_id}/status", json=body, headers=analyst)
        assert r.status_code == 409


def test_analyst_cannot_close_their_own_escalation(client):
    analyst, workspace_id, alert_id = escalated_alert(client)
    body = {"disposition": "False Positive", "reason": "looks fine"}
    assert client.post(f"/api/alerts/{alert_id}/close", json=body, headers=analyst).status_code == 409
    senior = add_user(workspace_id, "senior_analyst", "sam@example.com", "Sam")
    assert client.post(f"/api/alerts/{alert_id}/close", json=body, headers=senior).status_code == 200


def test_a_reason_of_only_spaces_is_refused(client):
    owner, analyst, key, _ = setup_workspace(client)
    send(client, key, 1)
    alert_id = alerts(client, analyst)["items"][0]["id"]
    body = {"disposition": "False Positive", "reason": "   "}
    assert client.post(f"/api/alerts/{alert_id}/close", json=body, headers=analyst).status_code == 422
    r = client.post(f"/api/alerts/{alert_id}/escalate", json={"reason": "  "}, headers=analyst)
    assert r.status_code == 422


# ---------- The live feed stops when the session ends ----------


def test_live_feed_closes_after_logout(client, monkeypatch):
    monkeypatch.setattr(main, "RECHECK_SECONDS", 0.2)
    owner, analyst, key, _ = setup_workspace(client)
    with client.websocket_connect(f"/ws/alerts?token={token_of(analyst)}") as ws:
        assert client.post("/api/auth/logout", headers=analyst).status_code == 204
        with pytest.raises(WebSocketDisconnect) as closed:
            ws.receive_json()
        assert closed.value.code == 4401


def test_live_feed_keeps_working_while_logged_in(client, monkeypatch):
    monkeypatch.setattr(main, "RECHECK_SECONDS", 0.2)
    owner, analyst, key, _ = setup_workspace(client)
    with client.websocket_connect(f"/ws/alerts?token={token_of(analyst)}") as ws:
        time.sleep(0.6)  # a few checks pass
        send(client, key, 1)
        assert ws.receive_json()["type"] == "alert.created"
