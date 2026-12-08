# ruff: noqa: F811  (the client fixture is shared from test_sensors, as test_alerts does)
from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from app import alerting, models
from app.security import create_access_token, hash_password
from tests.test_alerts import add_user, alerts, fake_scoring, send  # noqa: F401
from tests.test_sensors import TestingSession, client, connect, make_user  # noqa: F401


def ssh_rule(**changes):
    body = {
        "name": "SSH from outside",
        "description": "Logins to the SSH port",
        "conditions": [{"field": "dst_port", "operator": "equals", "value": "22"}],
        "match": "all",
        "severity": "High",
        "attack_category": "SSH-Patator",
    }
    body.update(changes)
    return body


def setup(client):
    """Owner with a sensor, plus an analyst and a SOC Manager in the same workspace."""
    owner, workspace_id = make_user(role="owner", plan="subscribed", email="owner@a.com")
    key = connect(client, owner)["sensor_key"]
    analyst = add_user(workspace_id, "analyst", "analyst@a.com")
    manager = add_user(workspace_id, "soc_manager", "manager@a.com", name="Sam")
    return owner, analyst, manager, key, workspace_id


def create(client, headers, **changes):
    r = client.post("/api/rules", json=ssh_rule(**changes), headers=headers)
    assert r.status_code == 201, r.text
    return r.json()


def audit_rows(workspace_id):
    with TestingSession() as db:
        rows = db.scalars(
            select(models.AuditEntry).where(models.AuditEntry.workspace_id == workspace_id)
        )
        return [(row.action, row.target, row.detail) for row in rows]


def audit_actions(workspace_id):
    return [action for action, _, _ in audit_rows(workspace_id)]


# ---------- Create (UC-SU-40) ----------


def test_owner_creates_a_rule_and_it_is_audited(client):
    owner, _, _, _, workspace_id = setup(client)
    rule = create(client, owner)
    assert rule["name"] == "SSH from outside"
    assert rule["is_active"] is True
    assert rule["alerts_triggered"] == 0
    assert rule["created_by"]["name"] == "Test"
    assert rule["conditions"] == [
        {"field": "dst_port", "operator": "equals", "value": "22", "value_to": None}
    ]
    assert audit_rows(workspace_id) == [
        ("Detection rule created", f"Rule {rule['id']}", "SSH from outside")
    ]


def test_soc_manager_can_create_but_analyst_cannot(client):
    _, analyst, manager, _, _ = setup(client)
    create(client, manager)
    r = client.post("/api/rules", json=ssh_rule(name="Other"), headers=analyst)
    assert r.status_code == 403


def test_rule_name_must_be_unique_in_the_workspace(client):
    owner, _, _, _, _ = setup(client)
    create(client, owner)
    r = client.post("/api/rules", json=ssh_rule(name="ssh FROM outside"), headers=owner)
    assert r.status_code == 409
    assert r.json()["detail"] == "A rule with this name already exists"


def test_other_workspaces_can_reuse_a_name(client):
    owner, _, _, _, _ = setup(client)
    create(client, owner)
    other, _ = make_user(role="owner", plan="subscribed", email="other@b.com")
    create(client, other)


def test_bad_conditions_are_rejected(client):
    owner, _, _, _, _ = setup(client)
    bad = [
        {"field": "dst_port", "operator": "equals", "value": "70000"},
        {"field": "dst_port", "operator": "equals", "value": ""},
        {"field": "dst_port", "operator": "in_subnet", "value": "10.0.0.0/8"},
        {"field": "src_ip", "operator": "greater_than", "value": "10.0.0.1"},
        {"field": "src_ip", "operator": "equals", "value": "10.0.0.300"},
        {"field": "total_bytes", "operator": "in_range", "value": "500", "value_to": "100"},
        {"field": "total_bytes", "operator": "in_range", "value": "500"},
        {"field": "protocol", "operator": "equals", "value": "6.5"},
    ]
    for condition in bad:
        r = client.post("/api/rules", json=ssh_rule(conditions=[condition]), headers=owner)
        assert r.status_code == 422, condition
    r = client.post("/api/rules", json=ssh_rule(conditions=[]), headers=owner)
    assert r.status_code == 422


def test_values_are_saved_in_a_standard_form(client):
    owner, _, _, _, _ = setup(client)
    rule = create(
        client,
        owner,
        conditions=[
            {"field": "src_ip", "operator": "in_subnet", "value": " 10.0.0.7/24 "},
            {"field": "total_bytes", "operator": "in_range", "value": "100.0", "value_to": "200"},
        ],
    )
    assert rule["conditions"][0]["value"] == "10.0.0.0/24"
    assert rule["conditions"][1]["value"] == "100"


def test_ended_trial_cannot_create_rules(client):
    owner, workspace_id = make_user(role="owner", plan="trial", email="t@a.com")
    with TestingSession() as db:
        db.get(models.Workspace, workspace_id).trial_ends_at = datetime.now(UTC) - timedelta(days=1)
        db.commit()
    r = client.post("/api/rules", json=ssh_rule(), headers=owner)
    assert r.status_code == 403


# ---------- View (UC-SU-41) ----------


def test_every_member_can_view_rules(client):
    owner, analyst, _, _, workspace_id = setup(client)
    create(client, owner)
    it_admin = add_user(workspace_id, "it_admin", "it@a.com")
    for headers in (analyst, it_admin):
        r = client.get("/api/rules", headers=headers)
        assert r.status_code == 200
        assert r.json()["total"] == 1


def test_rules_of_other_workspaces_are_hidden(client):
    owner, _, _, _, _ = setup(client)
    rule = create(client, owner)
    other, _ = make_user(role="owner", plan="subscribed", email="other@b.com")
    assert client.get("/api/rules", headers=other).json()["total"] == 0
    assert client.get(f"/api/rules/{rule['id']}", headers=other).status_code == 404


def test_staff_cannot_open_customer_rules(client):
    with TestingSession() as db:
        staff = models.User(
            name="ML", email="ml@vigil.com", password_hash=hash_password("password123"),
            role="ml_engineer", email_verified=True,
        )
        db.add(staff)
        db.commit()
        headers = {"Authorization": f"Bearer {create_access_token(staff)}"}
    assert client.get("/api/rules", headers=headers).status_code == 403


# ---------- Update (UC-SU-42) ----------


def test_owner_edits_and_turns_off_a_rule(client):
    owner, _, _, _, workspace_id = setup(client)
    rule = create(client, owner)
    r = client.put(
        f"/api/rules/{rule['id']}",
        json=ssh_rule(name="SSH renamed", severity="Critical", is_active=False),
        headers=owner,
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["name"] == "SSH renamed"
    assert body["severity"] == "Critical"
    assert body["is_active"] is False
    assert "Detection rule updated" in audit_actions(workspace_id)


def test_edit_keeps_its_own_name_but_not_anothers(client):
    owner, _, _, _, _ = setup(client)
    first = create(client, owner)
    create(client, owner, name="Second")
    r = client.put(f"/api/rules/{first['id']}", json=ssh_rule(), headers=owner)
    assert r.status_code == 200
    r = client.put(f"/api/rules/{first['id']}", json=ssh_rule(name="second"), headers=owner)
    assert r.status_code == 409


def test_analyst_cannot_edit(client):
    owner, analyst, _, _, _ = setup(client)
    rule = create(client, owner)
    r = client.put(f"/api/rules/{rule['id']}", json=ssh_rule(), headers=analyst)
    assert r.status_code == 403


# ---------- Delete (UC-SU-43) ----------


def test_delete_rule_keeps_its_alerts(client):
    owner, analyst, _, key, workspace_id = setup(client)
    rule = create(client, owner)
    send(client, key, 0, dst_port=22)
    assert client.delete(f"/api/rules/{rule['id']}", headers=owner).status_code == 204
    r = client.delete(f"/api/rules/{rule['id']}", headers=owner)
    assert r.status_code == 404
    assert r.json()["detail"] == "This rule no longer exists"
    body = alerts(client, analyst)
    assert body["total"] == 1
    assert body["items"][0]["rule_name"] == "SSH from outside"
    assert "Detection rule deleted" in audit_actions(workspace_id)


def test_analyst_cannot_delete(client):
    owner, analyst, _, _, _ = setup(client)
    rule = create(client, owner)
    assert client.delete(f"/api/rules/{rule['id']}", headers=analyst).status_code == 403


# ---------- Rules raise alerts ----------


def test_matching_flow_raises_a_rule_alert(client):
    owner, analyst, _, key, _ = setup(client)
    rule = create(client, owner)
    send(client, key, 0, dst_port=22)
    send(client, key, 0, dst_port=443)
    body = alerts(client, analyst)
    assert body["total"] == 1
    alert = body["items"][0]
    assert alert["detection_type"] == "Custom rule"
    assert alert["severity"] == "High"
    assert alert["attack_category"] == "SSH-Patator"
    assert alert["mitre"]["technique"] == "T1110 Brute Force"
    assert alert["rule_name"] == "SSH from outside"
    assert alert["sensors"] == ["Office gateway"]
    history = client.get(f"/api/alerts/{alert['id']}/history", headers=analyst).json()
    assert history[0]["note"] == "Rule: SSH from outside"
    one = client.get(f"/api/rules/{rule['id']}", headers=analyst).json()
    assert one["alerts_triggered"] == 1


def test_rule_wins_over_the_model_and_other_flows_still_go_to_the_model(client, fake_scoring):
    owner, analyst, _, key, _ = setup(client)
    create(client, owner)
    send(client, key, 1, dst_port=22)  # the model would also call this SSH-Patator
    send(client, key, 1, dst_port=80)
    types = sorted(a["detection_type"] for a in alerts(client, analyst)["items"])
    assert types == ["Custom rule", "Known attack"]


def test_inactive_rule_raises_nothing(client):
    owner, analyst, _, key, _ = setup(client)
    create(client, owner, is_active=False)
    send(client, key, 0, dst_port=22)
    assert alerts(client, analyst)["total"] == 0


def test_and_or_and_ranges_and_subnets(client):
    owner, analyst, _, key, _ = setup(client)
    create(
        client,
        owner,
        name="Big transfer from LAN",
        match="all",
        conditions=[
            {"field": "src_ip", "operator": "in_subnet", "value": "10.0.0.0/24"},
            {"field": "total_bytes", "operator": "in_range", "value": "1000", "value_to": "5000"},
        ],
    )
    create(
        client,
        owner,
        name="Telnet or FTP",
        match="any",
        conditions=[
            {"field": "dst_port", "operator": "equals", "value": "23"},
            {"field": "dst_port", "operator": "equals", "value": "21"},
        ],
    )
    send(client, key, 0, src_ip="10.0.0.9", total_bytes=3000, dst_port=443)  # first rule
    send(client, key, 0, src_ip="10.0.1.9", total_bytes=3000, dst_port=443)  # wrong subnet
    send(client, key, 0, src_ip="10.0.0.9", total_bytes=9000, dst_port=443)  # too many bytes
    send(client, key, 0, src_ip="192.168.1.2", total_bytes=1, dst_port=21)  # second rule
    names = sorted(a["rule_name"] for a in alerts(client, analyst)["items"])
    assert names == ["Big transfer from LAN", "Telnet or FTP"]


def test_rules_work_while_the_model_is_missing(client, monkeypatch):
    monkeypatch.setattr(alerting, "_scorer", None)
    monkeypatch.setattr(alerting, "_scorer_failed", True)
    owner, analyst, _, key, _ = setup(client)
    create(client, owner)
    send(client, key, 1, dst_port=22)
    send(client, key, 1, dst_port=80)
    body = alerts(client, analyst)
    assert body["total"] == 1
    assert body["items"][0]["detection_type"] == "Custom rule"


def test_model_alerts_have_no_rule_name(client):
    _, analyst, _, key, _ = setup(client)
    send(client, key, 1)
    assert alerts(client, analyst)["items"][0]["rule_name"] is None
