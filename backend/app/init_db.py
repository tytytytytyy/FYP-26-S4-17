"""Creates any tables that don't exist yet. Run from backend/ with: python -m app.init_db"""

from app import models  # noqa: F401  (loads the table classes so Base knows about them)
from sqlalchemy import update

from app.db import Base, SessionLocal, engine


def migrate_on_hold() -> int:
    """The On Hold status was removed. Its alerts become In Progress, or New if nobody holds them."""
    with SessionLocal() as db:
        held = db.execute(
            update(models.Alert)
            .where(models.Alert.status == "On Hold", models.Alert.assigned_to_id.is_not(None))
            .values(status="In Progress")
        ).rowcount
        loose = db.execute(
            update(models.Alert)
            .where(models.Alert.status == "On Hold", models.Alert.assigned_to_id.is_(None))
            .values(status="New")
        ).rowcount
        db.commit()
    return held + loose


def main() -> None:
    Base.metadata.create_all(engine)
    moved = migrate_on_hold()
    if moved:
        print(f"Moved {moved} On Hold alerts to In Progress (or New if nobody held them)")
    print("Tables ready:", ", ".join(sorted(Base.metadata.tables)))


if __name__ == "__main__":
    main()