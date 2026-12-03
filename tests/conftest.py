"""A real PostgreSQL for the tests: DATABASE_URL when set, otherwise one from pixeltable-pgserver."""

import os
import shutil
import tempfile
import uuid
from pathlib import Path

import psycopg
import pytest
from psycopg.conninfo import make_conninfo

import helpers

SCHEMA = (Path(__file__).parent.parent / "schema.sql").read_text()


@pytest.fixture(scope="session", autouse=True)
def started(tmp_path_factory):
    """The service's start-up, run once for the whole suite before the first request, with a key
    the key command made. The key is held by the app's module, so every client signs with it."""
    path = tmp_path_factory.mktemp("receipt") / "service.key"
    helpers.make_key("art9.test", path)
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("RECEIPT_KEY_FILE", str(path))
        with helpers.client:
            yield path


@pytest.fixture(scope="session")
def server_url():
    if url := os.environ.get("DATABASE_URL"):
        yield url
        return
    import pixeltable_pgserver

    directory = tempfile.mkdtemp(prefix="art9-pg-")
    server = pixeltable_pgserver.get_server(directory, cleanup_mode="stop")
    yield server.get_uri()
    server.cleanup()
    shutil.rmtree(directory, ignore_errors=True)


@pytest.fixture(autouse=True)
def database(server_url, monkeypatch):
    """Empty tables for each test, in a PostgreSQL schema of its own."""
    helpers.forget()
    name = f"art9_{uuid.uuid4().hex}"
    with psycopg.connect(server_url, autocommit=True) as connection:
        connection.execute(f"CREATE SCHEMA {name}")
        connection.execute(f"SET search_path TO {name}")
        connection.execute(SCHEMA)
    url = make_conninfo(server_url, options=f"-c search_path={name}", application_name=name)
    monkeypatch.setenv("DATABASE_URL", url)
    yield url
    with psycopg.connect(server_url, autocommit=True) as connection:
        connection.execute(f"DROP SCHEMA {name} CASCADE")
