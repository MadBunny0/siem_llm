from sqlalchemy import create_engine
from sqlalchemy.engine import make_url
from sqlalchemy.exc import ArgumentError
from sqlalchemy.orm import DeclarativeBase, sessionmaker
from app.config import settings

def _postgres_url(value: str):
    """Reject unsupported database schemes before opening any connection."""
    try:
        url = make_url(value)
    except (ArgumentError, TypeError, ValueError):
        # The input may include credentials, so do not chain a URL parser error.
        raise RuntimeError("DATABASE_URL must be a PostgreSQL connection URL.") from None
    if url.get_backend_name() != "postgresql":
        raise RuntimeError("DATABASE_URL must be a PostgreSQL connection URL.")
    return url


engine = create_engine(_postgres_url(settings.database_url), pool_pre_ping=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)

class Base(DeclarativeBase):
    pass

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
