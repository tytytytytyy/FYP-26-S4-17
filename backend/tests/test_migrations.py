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
