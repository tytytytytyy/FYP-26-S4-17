"""Creates any tables that don't exist yet. Run from backend/ with: python -m app.init_db"""

from app import models  # noqa: F401  (loads the table classes so Base knows about them)
from app.db import Base, engine


def main() -> None:
    Base.metadata.create_all(engine)
    print("Tables ready:", ", ".join(sorted(Base.metadata.tables)))


if __name__ == "__main__":
    main()