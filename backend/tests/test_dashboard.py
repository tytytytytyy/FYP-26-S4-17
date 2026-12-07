# ruff: noqa: F811  (the client fixture is shared from test_sensors, as test_alerts does)
import csv
import io
from datetime import UTC, datetime, timedelta

from app import models
from tests.test_alerts import add_user, alerts, fake_scoring, send, setup_workspace  # noqa: F401
from tests.test_sensors import TestingSession, client, connect, make_user  # noqa: F401

# FakeScorer in test_alerts: x=1 SSH-Patator High, x=2 Anomaly Medium, x=3 PortScan Low, x=0 normal.


def summary(client, headers):
    r = client.get("/api/dashboard/summary", headers=headers)
    assert r.status_code == 200, r.text
    return r.json()


def export(client, headers, **params):
    r = client.get("/api/alerts/export.csv", params=params, headers=headers)
    assert r.status_code == 200, r.text
    text = r.content.decode("utf-8-sig")
    return r, list(csv.DictReader(io.StringIO(text)))


def close_alert(client, headers, alert_id):
    assert (
        client.post(f"/api/alerts/{alert_id}/assign", json={}, headers=headers).status_code == 200
    )
    r = client.post(
        f"/api/alerts/{alert_id}/close",
        json={"disposition": "False Positive", "reason": "Known scanner"},
        headers=headers,
    )
    assert r.status_code == 200, r.text


# ---------- GET /api/dashboard/summary ----------


def test_empty_workspace_has_zeroes_and_24_hours(client):
    owner, analyst, key, _ = setup_workspace(client)
    body = summary(client, analyst)
    assert body["open_total"] == 0
    assert body["open_by_severity"] == {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    assert body["open_by_status"] == {"New": 0, "In Progress": 0, "On Hold": 0, "Escalated": 0}
    assert len(body["alerts_last_24h"]) == 24
    assert body["recent_critical_high"] == []
    assert body["traffic"]["sensors_total"] == 1


def test_counts_open_alerts_by_severity_status_tactic_and_category(client):
    owner, analyst, key, _ = setup_workspace(client)
    send(client, key, 1, 1, 2, 3, 0)
    body = summary(client, analyst)
    assert body["open_total"] == 4
    assert body["open_by_severity"] == {"Critical": 0, "High": 2, "Medium": 1, "Low": 1}
    assert body["open_by_status"]["New"] == 4
    tactics = {t["name"]: t["count"] for t in body["open_by_tactic"]}
    assert tactics["Credential Access"] == 2  # SSH-Patator
    assert tactics["Not mapped"] == 1  # the anomaly
    assert body["open_by_tactic"][-1]["name"] == "Not mapped"
    categories = {c["name"]: c["count"] for c in body["open_by_category"]}
    assert categories == {"SSH-Patator": 2, "Anomaly": 1, "PortScan": 1}
    assert sum(h["count"] for h in body["alerts_last_24h"]) == 4
    assert body["alerts_last_24h"][-1]["count"] == 4  # all raised this hour


def test_closed_alerts_leave_the_open_counts_but_stay_in_the_24h_chart(client):
    owner, analyst, key, _ = setup_workspace(client)
    send(client, key, 1, 3)
    low = next(a for a in alerts(client, analyst)["items"] if a["severity"] == "Low")
    close_alert(client, analyst, low["id"])
    body = summary(client, analyst)
    assert body["open_total"] == 1
    assert body["open_by_severity"]["Low"] == 0
    assert sum(h["count"] for h in body["alerts_last_24h"]) == 2


def test_recent_critical_high_are_newest_first_with_ips(client):
    owner, analyst, key, _ = setup_workspace(client)
    send(client, key, 1, 2, 3)
    send(client, key, 1)
    recent = summary(client, analyst)["recent_critical_high"]
    assert [r["severity"] for r in recent] == ["High", "High"]
    assert recent[0]["id"] > recent[1]["id"]
    assert recent[0]["attack_category"] == "SSH-Patator"
    assert recent[0]["src_ip"] and recent[0]["dst_ip"]


def test_traffic_counts_flows_in_the_last_minute_and_online_sensors(client):
    owner, analyst, key, _ = setup_workspace(client)
    send(client, key, 0, 0, 0, 1)
    traffic = summary(client, analyst)["traffic"]
    assert sum(traffic["flows_per_5s"]) == 4
    assert len(traffic["flows_per_5s"]) == 12
    assert traffic["flows_per_sec"] == round(4 / 60, 1)
    assert traffic["alerts_last_min"] == 1
    assert traffic["sensors_online"] == 1  # sending flows counts as being seen


def test_old_alerts_and_flows_are_outside_the_windows(client):
    owner, analyst, key, ws = setup_workspace(client)
    send(client, key, 1)
    with TestingSession() as db:
        long_ago = datetime.now(UTC) - timedelta(days=2)
        for a in db.query(models.Alert).all():
            a.created_at = long_ago
        for f in db.query(models.FlowRecord).all():
            f.received_at = long_ago
        db.commit()
    body = summary(client, analyst)
    assert sum(h["count"] for h in body["alerts_last_24h"]) == 0
    assert sum(body["traffic"]["flows_per_5s"]) == 0
    assert body["open_total"] == 1  # still open, just old


def test_summary_only_counts_own_workspace(client):
    owner, analyst, key, _ = setup_workspace(client)
    send(client, key, 1, 2)
    other_owner, _ = make_user(role="owner", plan="subscribed", email="owner@b.com")
    other_key = connect(client, other_owner, name="Other office")["sensor_key"]
    send(client, other_key, 1, 1, 1)
    assert summary(client, analyst)["open_total"] == 2
    assert summary(client, other_owner)["open_total"] == 3


def test_summary_roles(client):
    owner, analyst, key, ws = setup_workspace(client)
    for role in ("owner", "soc_manager", "senior_analyst", "it_admin"):
        headers = add_user(ws, role, f"{role}.check@a.com")
        assert client.get("/api/dashboard/summary", headers=headers).status_code == 200
    staff, _ = make_user(role="ml_engineer", email="ml@vigil.com")
    assert client.get("/api/dashboard/summary", headers=staff).status_code == 403
    assert client.get("/api/dashboard/summary").status_code == 401


# ---------- GET /api/alerts/export.csv ----------


def test_export_has_header_and_one_row_per_alert(client):
    owner, analyst, key, _ = setup_workspace(client)
    send(client, key, 1, 2, 0)
    r, rows = export(client, analyst)
    assert r.headers["content-type"].startswith("text/csv")
    assert "attachment" in r.headers["content-disposition"]
    assert ".csv" in r.headers["content-disposition"]
    assert len(rows) == 2
    known = next(row for row in rows if row["detection_type"] == "Known attack")
    assert known["attack_category"] == "SSH-Patator"
    assert known["mitre_tactic"] == "Credential Access"
    assert known["severity"] == "High"
    assert known["dst_port"] == "22"
    assert known["sensors"] == "Office gateway"


def test_export_uses_the_same_filters_as_the_queue(client):
    owner, analyst, key, _ = setup_workspace(client)
    send(client, key, 1, 2, 3)
    _, rows = export(client, analyst, severity="High")
    assert [row["severity"] for row in rows] == ["High"]
    _, rows = export(client, analyst, detection_type="Anomaly")
    assert [row["detection_type"] for row in rows] == ["Anomaly"]
    _, rows = export(client, analyst, q="portscan")
    assert [row["attack_category"] for row in rows] == ["PortScan"]
    _, rows = export(client, analyst, sort="-severity")
    assert [row["severity"] for row in rows] == ["High", "Medium", "Low"]


def test_export_includes_closed_alerts_with_disposition(client):
    owner, analyst, key, _ = setup_workspace(client)
    send(client, key, 3)
    alert_id = alerts(client, analyst)["items"][0]["id"]
    close_alert(client, analyst, alert_id)
    _, rows = export(client, analyst, status="Closed")
    assert rows[0]["disposition"] == "False Positive"
    assert rows[0]["disposition_reason"] == "Known scanner"
    assert rows[0]["closed_at"]


def test_export_blocks_spreadsheet_formulas(client):
    owner, analyst, key, _ = setup_workspace(client)
    send(client, key, 3)
    alert_id = alerts(client, analyst)["items"][0]["id"]
    client.post(f"/api/alerts/{alert_id}/assign", json={}, headers=analyst)
    client.post(
        f"/api/alerts/{alert_id}/close",
        json={"disposition": "False Positive", "reason": '=HYPERLINK("http://evil","x")'},
        headers=analyst,
    )
    _, rows = export(client, analyst)
    assert rows[0]["disposition_reason"].startswith("'=")


def test_export_only_own_workspace_and_roles(client):
    owner, analyst, key, ws = setup_workspace(client)
    send(client, key, 1)
    other_owner, _ = make_user(role="owner", plan="subscribed", email="owner@b.com")
    _, rows = export(client, other_owner)
    assert rows == []
    staff, _ = make_user(role="admin", email="admin@vigil.com")
    assert client.get("/api/alerts/export.csv", headers=staff).status_code == 403
    assert client.get("/api/alerts/export.csv").status_code == 401


def test_alert_by_id_still_works_next_to_export(client):
    owner, analyst, key, _ = setup_workspace(client)
    send(client, key, 1)
    alert_id = alerts(client, analyst)["items"][0]["id"]
    assert client.get(f"/api/alerts/{alert_id}", headers=analyst).status_code == 200
