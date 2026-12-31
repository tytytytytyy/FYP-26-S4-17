"""The Alembic migrations (docs/database-migrations.md).

These run on SQLite like the other tests. If test_migrations_match_the_models fails, someone
changed models.py without adding a migration: run
    alembic revision --autogenerate -m "what changed"
from backend/, check the new file in migrations/versions, and commit it.
"""

from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from sqlalchemy import create_engine, inspect, text

from app import init_db
from app.db import Base


def sqlite_engine(tmp_path):
    return create_engine(f"sqlite:///{tmp_path / 'test.db'}")


def version(engine):
    with engine.connect() as c:
        return c.execute(text("select version_num from alembic_version")).scalar()


def test_migrations_match_the_models(tmp_path):
    engine = sqlite_engine(tmp_path)
    assert init_db.upgrade(engine) is False  # a new database, built only by the migrations
    with engine.connect() as c:
        differences = compare_metadata(
            MigrationContext.configure(c, opts={"compare_type": True}), Base.metadata
        )
    assert differences == [], f"models.py has changes with no migration: {differences}"


def test_running_it_again_changes_nothing(tmp_path):
    engine = sqlite_engine(tmp_path)
    init_db.upgrade(engine)
    first = version(engine)
    assert init_db.upgrade(engine) is False
    assert version(engine) == first


def test_database_from_before_alembic_keeps_its_data(tmp_path):
    # The tables as they were in December 2026, with no record of migrations.
    engine = sqlite_engine(tmp_path)
    config = Config(str(init_db.ALEMBIC_INI))
    with engine.begin() as c:
        config.attributes["connection"] = c
        command.upgrade(config, init_db.BASELINE)
        c.execute(text("drop table alembic_version"))
        c.execute(
            text(
                "insert into workspaces (name, plan, min_confidence, model_improvement_opt_in, created_at)"
                " values ('Demo Co', 'trial', 0.5, 0, '2026-12-01')"
            )
        )
        c.execute(text("drop table feedback"))  # an older database missing a newer table
    assert init_db.upgrade(engine) is True
    with engine.connect() as c:
        assert c.execute(text("select name from workspaces")).scalar() == "Demo Co"
    assert "feedback" in inspect(engine).get_table_names()
    assert init_db.upgrade(engine) is False  # recorded now, so the next run is a normal one


def test_baseline_tables_list_matches_the_baseline_migration(tmp_path):
    # init_db adds only these tables to a pre-Alembic database, so the list must be exactly
    # what migration 0001 creates.
    engine = sqlite_engine(tmp_path)
    config = Config(str(init_db.ALEMBIC_INI))
    with engine.begin() as c:
        config.attributes["connection"] = c
        command.upgrade(config, init_db.BASELINE)
    created = set(inspect(engine).get_table_names()) - {"alembic_version"}
    assert created == set(init_db.BASELINE_TABLES)


def test_triage_redesign_migration_moves_on_hold_alerts_and_unassigns_escalations(tmp_path):
    engine = sqlite_engine(tmp_path)
    config = Config(str(init_db.ALEMBIC_INI))
    with engine.begin() as c:
        config.attributes["connection"] = c
        command.upgrade(config, "0001")
        c.execute(text(
            "insert into workspaces (id, name, plan, min_confidence, model_improvement_opt_in, created_at)"
            " values (1, 'Co', 'trial', 0.5, 0, '2026-12-01')"
        ))
        for uid, role in ((1, "analyst"), (2, "senior_analyst")):
            c.execute(text(
                "insert into users (id, workspace_id, name, email, password_hash, role, email_verified,"
                " failed_logins, token_version, is_suspended, created_at)"
                f" values ({uid}, 1, 'U{uid}', 'u{uid}@a.com', 'x', '{role}', 1, 0, 0, 0, '2026-12-01')"
            ))
        c.execute(text(
            "insert into sensors (id, workspace_id, name, key_hash, created_at)"
            " values (1, 1, 's', 'k', '2026-12-01')"
        ))
        # (id, status, assigned_to): old data as the old code left it
        rows = [
            (1, "On Hold", 1),     # held by an analyst
            (2, "On Hold", None),  # held by nobody
            (3, "Escalated", 1),   # still assigned to the analyst who escalated it
            (4, "Escalated", 2),   # a Senior Analyst had taken it over
            (5, "In Progress", 1),
            (6, "Closed", 1),
        ]
        for alert_id, status, holder in rows:
            c.execute(text(
                "insert into flows (id, flow_id, sensor_id, workspace_id, data, received_at)"
                f" values ({alert_id}, 'f{alert_id}', 1, 1, '{{}}', '2026-12-01')"
            ))
            c.execute(text(
                "insert into alerts (id, workspace_id, flow_pk, severity, confidence, detection_type,"
                " sensor_names, status, assigned_to_id, created_at)"
                f" values ({alert_id}, 1, {alert_id}, 'High', 0.9, 'Known attack', '[]', '{status}',"
                f" {holder if holder else 'NULL'}, '2026-12-01')"
            ))
        command.upgrade(config, "head")
        got = {r[0]: (r[1], r[2]) for r in c.execute(text("select id, status, assigned_to_id from alerts"))}
    assert got == {
        1: ("In Progress", 1),
        2: ("New", None),
        3: ("Escalated", None),  # waits for a reviewer now
        4: ("Escalated", 2),     # a reviewer's hold is kept
        5: ("In Progress", 1),
        6: ("Closed", 1),
    }
