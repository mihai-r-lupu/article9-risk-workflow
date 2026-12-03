"""The service refuses to start under a login that could see past the rules: each case starts the
real server, as README "Run it" does, with that DATABASE_URL."""

import contextlib
import os
import re
import secrets
import subprocess
import sys
import threading
import uuid
from pathlib import Path

import httpx2
import psycopg
import pytest
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict, make_conninfo

from helpers import account, bearer

ROOT = Path(__file__).parent.parent
SEES_ALL = ("The service's database login could see every company's data: it {}. "
            "Start it with the service's own login, as README \"Run it\" shows.")
SUPERUSER = SEES_ALL.format("is, or can act as, a superuser")
SKIPS = SEES_ALL.format("can skip row security, or can act as a role that can")
OWNS = SEES_ALL.format("owns the tables or can act as their owner")
UNCHECKED = "The service could not connect to the database in DATABASE_URL to check its login."


@contextlib.contextmanager
def served(url):
    """The server started with this DATABASE_URL (None: without one). Gives the address it serves
    at, or None if it ended without serving, the lines it printed by then, and the process."""
    __tracebackhide__ = True  # pytest would print the URL, which may hold a password
    env = {**os.environ, "PYTHONUNBUFFERED": "1"}
    del env["DATABASE_URL"]
    if url is not None:
        env["DATABASE_URL"] = url
    process = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "app.main:app", "--no-proxy-headers", "--port", "0"],
        cwd=ROOT, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    watchdog = threading.Timer(60, process.kill)
    watchdog.start()
    try:
        printed, address = [], None
        for line in process.stdout:
            printed.append(line.rstrip("\n"))
            if found := re.search(r"Uvicorn running on (\S+)", line):
                address = found[1]
                break
        if address is None:
            process.wait()
        yield address, printed, process
    finally:
        watchdog.cancel()
        process.kill()
        process.communicate()


def refusal(url):
    """The lines printed by a start that must end without serving."""
    __tracebackhide__ = True
    with served(url) as (address, printed, process):
        assert address is None, "the service started and is serving"
        status = process.returncode
        assert status != 0, "the service ended as if all were well"
        return printed


def said(printed):
    """The service's own refusals among the printed lines."""
    return [line for line in printed if line.startswith("RuntimeError:")]


@pytest.fixture
def role(database):
    """Makes roles for one test and removes them when it ends, so that none that sees past the
    rules stays behind on a server that was given. Gives the name, and DATABASE_URL for it."""
    made = []

    def make(*options, member_of=()):
        name, password = f"art9_t_{uuid.uuid4().hex}", secrets.token_urlsafe(16)
        with psycopg.connect(database, autocommit=True) as owner:
            owner.execute(sql.SQL("CREATE ROLE {} {} PASSWORD {}").format(
                sql.Identifier(name), sql.SQL(" ").join(map(sql.SQL, options)), sql.Literal(password)))
            made.append(name)
            for group in member_of:
                owner.execute(sql.SQL("GRANT {} TO {}").format(sql.Identifier(group), sql.Identifier(name)))
        return name, make_conninfo(os.environ["DATABASE_URL"], user=name, password=password)

    yield make
    with psycopg.connect(database, autocommit=True) as owner:
        for name in reversed(made):
            for statement in ("REASSIGN OWNED BY {} TO CURRENT_USER", "DROP OWNED BY {}", "DROP ROLE {}"):
                owner.execute(sql.SQL(statement).format(sql.Identifier(name)))


def test_under_a_superuser_the_service_does_not_start():
    """Red without the check at start-up."""
    told = said(refusal(os.environ["OWNER_DATABASE_URL"]))  # the tests' own SQL runs as a superuser

    assert told == [f"RuntimeError: {SUPERUSER}"]


def test_under_a_login_that_skips_row_security_the_service_does_not_start(role):
    """Red if only superusers are looked for."""
    _, url = role("LOGIN", "BYPASSRLS", member_of=["art9_service"])

    told = said(refusal(url))

    assert told == [f"RuntimeError: {SKIPS}"]


def test_under_a_login_that_could_act_as_the_owner_of_a_table_the_service_does_not_start(role):
    """Red if only the login's own tables, or only the roles it inherits from, are looked at."""
    holder, _ = role("NOLOGIN")
    login, url = role("LOGIN", member_of=["art9_service"])
    with psycopg.connect(os.environ["OWNER_DATABASE_URL"], autocommit=True) as owner:
        owner.execute(sql.SQL("ALTER TABLE systems OWNER TO {}").format(sql.Identifier(holder)))
        owner.execute(sql.SQL("GRANT {} TO {} WITH INHERIT FALSE").format(
            sql.Identifier(holder), sql.Identifier(login)))

    told = said(refusal(url))

    assert told == [f"RuntimeError: {OWNS}"]


def test_under_a_login_that_could_act_as_a_role_that_skips_row_security_the_service_does_not_start(role):
    """Red if only the login's own attributes, or only the roles it was given directly, are read."""
    skips, _ = role("NOLOGIN", "BYPASSRLS")
    between, _ = role("NOLOGIN", member_of=[skips])
    _, url = role("LOGIN", member_of=["art9_service", between])

    told = said(refusal(url))

    assert told == [f"RuntimeError: {SKIPS}"]


def test_under_the_restricted_login_the_service_starts_and_answers():
    """Red if being a member of any role counts as being able to act as the owner."""
    token = account("bob")["token"]  # the tables exist, and someone can sign in

    with served(os.environ["DATABASE_URL"]) as (address, printed, _):
        serving = address is not None
        assert serving, f"the service did not start: {said(printed)}"
        status = httpx2.get(f"{address}/systems", headers=bearer(token), timeout=30).status_code

    assert status == 200


CANNOT_CHECK = {
    "closed-port": "postgresql://art9_app:Zq7-made-up@127.0.0.1:1/art9",
    "unreadable-password": "postgresql://art9_app:Zq7%zz@127.0.0.1:5432/art9",
    "unset": None,
    "empty": "",
}


@pytest.mark.parametrize("case", CANNOT_CHECK)  # the case's name: pytest would print a URL and its password
def test_when_the_login_cannot_be_checked_the_service_does_not_start(case, monkeypatch):
    """Red if the driver's own words come out, or a missing setting connects wherever libpq's
    defaults say."""
    # libpq's defaults point at the tests' server, as a host's could: they must not be used.
    server = conninfo_to_dict(os.environ["OWNER_DATABASE_URL"])
    for key, variable in (("host", "PGHOST"), ("port", "PGPORT"), ("user", "PGUSER"),
                          ("password", "PGPASSWORD"), ("dbname", "PGDATABASE")):
        if server.get(key):
            monkeypatch.setenv(variable, str(server[key]))

    printed = refusal(CANNOT_CHECK[case])

    # Compared first: a failure must not repeat what was printed.
    told = f"RuntimeError: {UNCHECKED}" in printed
    assert told, "the refusal is not the one for a login that cannot be checked"
    password = any("Zq7" in line for line in printed)
    assert not password, "the output holds the password"
    driver = any("psycopg" in line for line in printed)
    assert not driver, "the output holds the driver's error"
