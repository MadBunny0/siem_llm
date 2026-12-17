"""Runtime accepts only PostgreSQL URLs and never echoes URL credentials."""

import pytest

from app.db import _postgres_url


def test_accepts_configured_postgresql_driver():
    url = _postgres_url("postgresql+psycopg://test@127.0.0.1:5432/synthetic")
    assert url.drivername == "postgresql+psycopg"
    assert url.database == "synthetic"


@pytest.mark.parametrize("value", [
    "unsupported://test:synthetic@127.0.0.1/app",
    "postgresql+psycopg://test:synthetic@127.0.0.1:invalid-port/app",
    "invalid-synthetic-url",
])
def test_rejects_non_postgres_or_malformed_url_without_showing_credentials(value):
    with pytest.raises(RuntimeError, match=r"^DATABASE_URL must be a PostgreSQL connection URL\.$"):
        _postgres_url(value)
