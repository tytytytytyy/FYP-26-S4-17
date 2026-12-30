"""Brings the database up to date. Run from backend/ with: python -m app.init_db

It runs the Alembic migrations in backend/migrations, so tables and columns added later reach
everyone's database without wiping it (docs/database-migrations.md).

A database made before Alembic (by the old create_all) has tables but no record of migrations.
The first run adds any baseline table it is missing, records it as being at the baseline, then
applies anything newer. Data is never deleted.
"""

from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import Engine, inspect

from app import models  # noqa: F401  (loads the table classes so Base knows about them)
from app.db import Base, engine

ALEMBIC_INI = Path(__file__).resolve().parent.parent / "alembic.ini"
BASELINE = "0001"
# The tables the baseline migration creates. Only these are added to a pre-Alembic database,
# so a table from a later migration is still created by that migration, not here.
BASELINE_TABLES = [
    "alert_events",
    "alerts",
    "audit_log",
    "auth_tokens",
    "detection_rules",
    "feedback",
    "flows",
    "model_improvement_consents",
    "rule_alerts",
    "sensors",
    "threshold_range",
    "users",
    "workspaces",
]


def upgrade(db_engine: Engine = engine) -> bool:
    """Applies every migration this database is missing. Returns True if it was made before Alembic."""
    config = Config(str(ALEMBIC_INI))
    with db_engine.begin() as connection:
        config.attributes["connection"] = connection
        tables = set(inspect(connection).get_table_names())
        made_before_alembic = bool(tables) and "alembic_version" not in tables
        if made_before_alembic:
            baseline = [Base.metadata.tables[name] for name in BASELINE_TABLES]
            Base.metadata.create_all(connection, tables=baseline)
            command.stamp(config, BASELINE)
        command.upgrade(config, "head")
    return made_before_alembic


def main() -> None:
    if upgrade():
        print("Existing database recorded at the baseline. Your data is unchanged.")
    print("Database is up to date:", ", ".join(sorted(Base.metadata.tables)))


if __name__ == "__main__":
    main()
