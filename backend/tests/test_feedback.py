# ruff: noqa: F811  (the client fixture is shared from test_sensors, as test_alerts does)
from app import models
from app.security import create_access_token, hash_password
from tests.test_alerts import add_user
from tests.test_sensors import TestingSession, client, make_user  # noqa: F401

GOOD = {"category": "Bug report", "rating": 4, "comments": "The chart froze once."}


def staff(role="admin", email="admin@vigil.com"):
    """A Vigil staff account, which has no workspace."""
    with TestingSession() as db:
        user = models.User(
            workspace_id=None, name="Ada Admin", email=email,
            password_hash=hash_password("password123"), role=role, email_verified=True,
        )
        db.add(user)
        db.commit()
        return {"Authorization": f"Bearer {create_access_token(user)}"}


def send(client, headers, **changes):
    return client.post("/api/feedback", json={**GOOD, **changes}, headers=headers)


def listing(client, headers, **params):
    r = client.get("/api/admin/feedback", params=params, headers=headers)
    assert r.status_code == 200, r.text
    return r.json()


# ---------- POST /api/feedback (UC-SU-22) ----------


def test_customer_sends_feedback(client):
    owner, _ = make_user()
    r = send(client, owner, comments="  The chart froze once.  ")
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["category"] == "Bug report"
    assert body["rating"] == 4
    assert body["comments"] == "The chart froze once."  # ends trimmed
    assert body["status"] == "New"
    assert body["sender"]["email"] == "owner@test.com"
    assert body["workspace"] == "Test Co"


def test_every_customer_role_can_send(client):
    owner, workspace_id = make_user()
    for i, role in enumerate(["soc_manager", "senior_analyst", "analyst", "it_admin"]):
        headers = add_user(workspace_id, role, f"u{i}@test.com")
        assert send(client, headers).status_code == 201, role


def test_staff_cannot_send(client):
    for role in ["admin", "ml_engineer"]:
        assert send(client, staff(role, f"{role}@vigil.com")).status_code == 403


def test_needs_login(client):
    assert client.post("/api/feedback", json=GOOD).status_code == 401


def test_rejects_bad_fields(client):
    owner, _ = make_user()
    assert send(client, owner, category="Praise").status_code == 422
    assert send(client, owner, rating=0).status_code == 422
    assert send(client, owner, rating=6).status_code == 422
    assert send(client, owner, comments="   ").status_code == 422
    r = client.post("/api/feedback", json={"category": "General", "rating": 3}, headers=owner)
    assert r.status_code == 422


def test_comments_limit_is_1000(client):
    owner, _ = make_user()
    assert send(client, owner, comments="a" * 1000).status_code == 201
    r = send(client, owner, comments="a" * 1001)
    assert r.status_code == 422
    assert "1,000 characters or less" in r.text


# ---------- GET /api/admin/feedback (UC-AD-18) ----------


def test_admin_sees_newest_first_with_sender_and_company(client):
    owner, _ = make_user()
    send(client, owner, comments="first")
    send(client, owner, comments="second")
    body = listing(client, staff())
    assert body["total"] == 2
    assert [f["comments"] for f in body["items"]] == ["second", "first"]
    assert body["items"][0]["sender"]["name"] == "Test"
    assert body["items"][0]["workspace"] == "Test Co"


def test_only_admin_can_list(client):
    owner, _ = make_user()
    assert client.get("/api/admin/feedback", headers=owner).status_code == 403
    ml = staff("ml_engineer", "ml@vigil.com")
    assert client.get("/api/admin/feedback", headers=ml).status_code == 403
    assert client.get("/api/admin/feedback").status_code == 401


def test_empty_list(client):
    assert listing(client, staff()) == {"items": [], "total": 0}


def test_filters_by_category_rating_and_status(client):
    owner, _ = make_user()
    send(client, owner, category="Bug report", rating=1)
    send(client, owner, category="Feature request", rating=5)
    send(client, owner, category="General", rating=5)
    admin = staff()
    assert listing(client, admin, category="Feature request")["total"] == 1
    assert listing(client, admin, rating=5)["total"] == 2
    assert listing(client, admin, category="General", rating=1)["total"] == 0
    assert listing(client, admin, status="New")["total"] == 3
    assert client.get("/api/admin/feedback", params={"rating": 9}, headers=admin).status_code == 422


def test_pages_of_50(client):
    owner, _ = make_user()
    for i in range(53):
        send(client, owner, comments=f"note {i}")
    admin = staff()
    first = listing(client, admin)
    assert first["total"] == 53 and len(first["items"]) == 50
    second = listing(client, admin, page=2)
    assert [f["comments"] for f in second["items"]] == ["note 2", "note 1", "note 0"]


def test_feedback_from_every_workspace(client):
    a, _ = make_user(email="a@a.com")
    b, _ = make_user(email="b@b.com")
    send(client, a)
    send(client, b)
    assert listing(client, staff())["total"] == 2


# ---------- POST /api/admin/feedback/{id}/review ----------


def test_admin_marks_reviewed(client):
    owner, _ = make_user()
    fid = send(client, owner).json()["id"]
    admin = staff()
    r = client.post(f"/api/admin/feedback/{fid}/review", headers=admin)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "Reviewed"
    # Doing it again is fine and changes nothing.
    assert client.post(f"/api/admin/feedback/{fid}/review", headers=admin).json()["status"] == "Reviewed"
    assert listing(client, admin, status="New")["total"] == 0
    assert listing(client, admin, status="Reviewed")["total"] == 1


def test_review_unknown_and_not_admin(client):
    owner, _ = make_user()
    fid = send(client, owner).json()["id"]
    assert client.post("/api/admin/feedback/999/review", headers=staff()).status_code == 404
    assert client.post(f"/api/admin/feedback/{fid}/review", headers=owner).status_code == 403


def test_deleted_user_shows_as_null_sender(client):
    owner, _ = make_user()
    send(client, owner)
    with TestingSession() as db:
        fb = db.query(models.Feedback).one()
        fb.user_id = None  # what ondelete=SET NULL does on PostgreSQL
        db.commit()
    item = listing(client, staff())["items"][0]
    assert item["sender"] is None
    assert item["workspace"] == "Test Co"
