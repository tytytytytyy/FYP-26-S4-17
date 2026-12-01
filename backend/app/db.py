from collections.abc import Generator

from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.config import settings

engine = create_engine(settings.database_url)
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


class Base(DeclarativeBase):
    """Parent class for every database table."""


def get_db() -> Generator[Session, None, None]:
    """Gives each request its own database session and always closes it afterwards."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()