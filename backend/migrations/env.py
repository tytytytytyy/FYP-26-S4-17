"""How Alembic connects: the same database and tables the app uses.

init_db (and the migration test) pass in an open connection; the alembic command line opens one
from DATABASE_URL in .env, like the app does.
"""

from alembic import context

from app import models  # noqa: F401  (loads every table class into Base.metadata)
from app.db import Base, engine

target_metadata = Base.metadata


def run(connection) -> None:
    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        compare_type=True,  # a changed column type counts as a change
        render_as_batch=True,  # lets SQLite (used by the tests) change columns too
    )
    with context.begin_transaction():
        context.run_migrations()


connection = context.config.attributes.get("connection")
if connection is not None:
    run(connection)
else:
    with engine.connect() as new_connection:
        run(new_connection)
