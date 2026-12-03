"""A real PostgreSQL for the tests: DATABASE_URL when set, otherwise one from pixeltable-pgserver.

The service runs as a login of the tests' own that is a member of schema.sql's role and nothing
else, so every request goes through the database's rules. The tests' own SQL runs as the owner.
"""

import os
import secrets
import shutil
import tempfile
import uuid
from pathlib import Path

import psycopg
import pytest
from psycopg import sql
from psycopg.conninfo import make_conninfo

import helpers

SCHEMA = (Path(__file__).parent.parent / "schema.sql").read_text()
SERVICE_LOGIN = "art9_test_service"  # it stays behind on a server that was given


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
    """A superuser's connection to the server the tests use."""
    if url := os.environ.get("DATABASE_URL"):
        yield url
        return
    import pixeltable_pgserver

    directory = tempfile.mkdtemp(prefix="art9-pg-")
    server = pixeltable_pgserver.get_server(directory, cleanup_mode="stop")
    yield server.get_uri()
    server.cleanup()
    shutil.rmtree(directory, ignore_errors=True)


class Hidden(str):
    """A password pytest does not print when a fixture that holds it fails."""

    def __repr__(self):
        return "'<hidden>'"


@pytest.fixture(scope="session")
def service_password(server_url):
    """The service's login, made if it is not there, with a password of this run."""
    password = Hidden(secrets.token_urlsafe(16))
    login = sql.Identifier(SERVICE_LOGIN)
    with psycopg.connect(server_url, autocommit=True) as connection:
        if not connection.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", [SERVICE_LOGIN]).fetchone():
            connection.execute(sql.SQL("CREATE ROLE {}").format(login))
        connection.execute(sql.SQL("ALTER ROLE {} LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD {}").format(
            login, sql.Literal(password)))
    return password


@pytest.fixture(scope="session", autouse=True)
def started(server_url, service_password):
    """The service's start-up, run once for the whole suite before the first request, under the
    tests' own service login: the app's client stays entered until the last test."""
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("DATABASE_URL", make_conninfo(server_url, user=SERVICE_LOGIN, password=service_password))
        with helpers.client:
            yield


@pytest.fixture(autouse=True)
def database(server_url, service_password, monkeypatch):
    """Empty tables for each test, in a PostgreSQL schema of its own. Gives the owner's URL."""
    helpers.forget()
    name = f"art9_{uuid.uuid4().hex}"
    with psycopg.connect(server_url, autocommit=True) as connection:
        connection.execute(f"CREATE SCHEMA {name}")
        connection.execute(f"SET search_path TO {name}")
        connection.execute(SCHEMA)
        connection.execute(sql.SQL("GRANT art9_service TO {}").format(sql.Identifier(SERVICE_LOGIN)))
    url = make_conninfo(server_url, options=f"-c search_path={name}", application_name=name)
    monkeypatch.setenv("DATABASE_URL", make_conninfo(url, user=SERVICE_LOGIN, password=service_password))
    monkeypatch.setenv("OWNER_DATABASE_URL", url)
    yield url
    with psycopg.connect(server_url, autocommit=True) as connection:
        connection.execute(f"DROP SCHEMA {name} CASCADE")
