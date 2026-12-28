# Database migrations (Alembic)

The tables are defined in `backend/app/models.py`. Alembic keeps every database (yours, your
teammates', the live one) in step with that file, without wiping data.

Each change to the tables is a small numbered script in `backend/migrations/versions`, called a
migration. A database remembers which migrations it has run (in a table called `alembic_version`),
so it only ever runs the ones it is missing.

## Everyday use: after every `git pull`

From `backend/`, with the venv on:

```
python -m app.init_db
```

- New database: it creates every table.
- Your existing database: it applies only the migrations you are missing. Your data stays.
- Already up to date: it does nothing.

The first time you run it after Alembic was added, it prints
`Existing database recorded at the baseline. Your data is unchanged.` That is expected: your
database was made before Alembic, so it is recorded as being at the starting point (migration
`0001`), and nothing in it changes.

## When you change `models.py`

Any change to a table (a new table, a new or changed column, a new index) needs a migration in
the same pull request. CI fails without one (`tests/test_migrations.py`).

1. Change `models.py`.
2. Bring your own database up to date first: `python -m app.init_db`
3. Generate the migration from `backend/`:
   ```
   alembic revision --autogenerate -m "add escalation level to alerts"
   ```
   It writes a new file in `migrations/versions`, comparing `models.py` with your database.
4. Read the file. Autogenerate is a draft, not always right:
   - A renamed column shows up as one column dropped and another added, which would delete its
     data. Change it to `batch_op.alter_column(..., new_column_name=...)`.
   - A new column that cannot be empty (`nullable=False`) on a table that already has rows needs
     a `server_default`, or existing rows have no value.
5. Apply it: `python -m app.init_db`, then run the tests.
6. Commit `models.py` and the new migration file together.

## Changing data, not just tables

When existing rows need updating to fit a change (for example turning every `On Hold` alert into
`In Progress`), write that inside the migration's `upgrade()`:

```python
op.execute("UPDATE alerts SET status = 'In Progress' WHERE status = 'On Hold'")
```

It runs once, in order, on every database, together with the table changes.

## If something goes wrong

- `Can't locate revision`: your branch is missing a migration someone else merged. `git pull`
  from `main`, then run `python -m app.init_db` again.
- Two people added a migration at the same time: Alembic reports "multiple heads". The second
  person runs `alembic merge heads -m "merge"` and commits the result.
- Your local database is in a strange state and its data does not matter: reset it with
  `docker compose down -v`, then `docker compose up -d db` and `python -m app.init_db`.
