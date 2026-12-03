"""The first-admin command, run as a person would run it: sign-in check 7 and companies check 8."""

import re
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import psycopg
import pytest

from helpers import account, bearer, client, rows, set_up, sign_in, token_of
from test_concurrency import wait_until_waiting

ROOT = Path(__file__).parent.parent
REFUSED = "An admin already exists. Nothing was created.\n"
EMAIL_TAKEN = "An account with this email already exists. Nothing was created.\n"
CODE_LINE = r"Setup code, shown once, valid until (\d{4}-\d\d-\d\d \d\d:\d\d) UTC: ([A-Za-z0-9_-]{22,})\n"


def arguments(company="Acme", email="alice@example.com", name="Alice"):
    return [sys.executable, "-m", "app.first_admin", "--company", company, "--email", email, "--name", name]


class Said(str):
    """What the command printed. A failure shows it with the setup code hidden."""

    def __repr__(self):
        return repr(re.sub(r"(UTC: )\S+", r"\1<the code>", str(self)))


def run(**asked):
    done = subprocess.run(arguments(**asked), cwd=ROOT, capture_output=True, text=True, timeout=60)
    return done.returncode, Said(done.stdout)


def code_from(output, first_line):
    """The setup code of an output that is exactly the stated two lines."""
    found = re.fullmatch(re.escape(first_line) + r"\n" + CODE_LINE, output)
    assert found, repr(output)
    until = datetime.strptime(found[1], "%Y-%m-%d %H:%M").replace(tzinfo=timezone.utc)
    assert abs(until - datetime.now(timezone.utc) - timedelta(days=7)) < timedelta(minutes=2), found[1]
    return found[2]


def stored(database):
    return rows(database, "SELECT c.name, a.email, a.name, a.admin, a.password_hash IS NULL, a.created_by "
                          "FROM accounts a JOIN companies c ON c.id = a.company_id ORDER BY a.id")


def companies(database):
    return rows(database, "SELECT count(*) FROM companies")[0][0]


CREATED = "Created company Acme and admin alice@example.com."
REISSUED = "Admin alice@example.com has not chosen a password yet."


def test_the_command_creates_the_company_and_its_first_admin(database):
    """Red if the words, the exit code or what is created change."""
    status, output = run(company=" Acme ", email=" alice@example.com ")

    assert status == 0
    code = code_from(output, CREATED)
    assert stored(database) == [("Acme", "alice@example.com", "Alice", True, True, None)]
    assert set_up("alice@example.com", code).status_code == 204
    assert sign_in("alice@example.com").status_code == 200


@pytest.mark.parametrize("chose_a_password, email", [
    (False, "mallory@example.com"), (True, "alice@example.com"), (True, "mallory@example.com"),
], ids=["another-email", "password-chosen", "chosen-and-another-email"])
def test_once_an_admin_exists_the_command_creates_nothing(database, chose_a_password, email):
    """Red without the refusal."""
    code = code_from(run()[1], CREATED)
    if chose_a_password:
        assert set_up("alice@example.com", code).status_code == 204
    before = stored(database)

    assert run(email=email, name="Mallory") == (1, REFUSED)

    assert (stored(database), companies(database)) == (before, 1)
    if not chose_a_password:
        assert set_up("alice@example.com", code).status_code == 204  # her first code still works


def test_with_more_than_one_admin_the_command_creates_nothing(database):
    """Red if the re-issue is offered when the admin is not the only one."""
    code_from(run()[1], CREATED)
    with psycopg.connect(database) as connection:
        connection.execute("INSERT INTO accounts (company_id, email, email_key, name, admin, created_at) "
                           "SELECT company_id, 'b@example.com', 'b@example.com', 'B', true, now() FROM accounts")

    assert run() == (1, REFUSED)


def test_the_only_admin_without_a_password_gets_a_new_code(database):
    """Red if there is no way back from a code that ran out, or the old code goes on working."""
    old = code_from(run()[1], CREATED)
    with psycopg.connect(database) as connection:
        connection.execute("UPDATE accounts SET setup_code_expires_at = now() - interval '1 day'")

    status, output = run(email="ALICE@example.com", name="Ignored")

    assert status == 0
    new = code_from(output, REISSUED)
    assert stored(database) == [("Acme", "alice@example.com", "Alice", True, True, None)]
    assert companies(database) == 1
    assert set_up("alice@example.com", old).status_code == 401
    assert set_up("alice@example.com", new).status_code == 204


def test_the_new_code_replaces_one_that_had_not_run_out():
    """Red if the earlier code still works after a new one is given."""
    old = code_from(run()[1], CREATED)
    new = code_from(run()[1], REISSUED)

    assert set_up("alice@example.com", old).status_code == 401
    assert set_up("alice@example.com", new).status_code == 204


def test_two_runs_at_once_create_one_admin(database):
    """Red without the lock."""
    started = []
    with psycopg.connect(database) as blocker:
        blocker.execute("LOCK TABLE accounts IN SHARE MODE")  # no account can be written yet
        for count, email in enumerate(("alice@example.com", "bella@example.com"), start=1):
            started.append(subprocess.Popen(arguments(email=email), cwd=ROOT, text=True,
                                            stdout=subprocess.PIPE, stderr=subprocess.PIPE))
            wait_until_waiting(database, count)
        blocker.commit()
    finished = [(Said(process.communicate(timeout=60)[0]), process.returncode) for process in started]

    assert [status for _, status in finished] == [0, 1], finished
    assert finished[1][0] == REFUSED
    assert [row[1] for row in stored(database)] == ["alice@example.com"]
    assert companies(database) == 1


@pytest.mark.parametrize("asked", [{"email": "no-at-sign"}, {"name": "  "}, {"company": ""}],
                         ids=["email-without-at", "blank-name", "empty-company"])
def test_the_command_refuses_what_a_request_would_refuse(database, asked):
    """Red if the command takes text the service would not."""
    status, output = run(**asked)

    assert (status, output) == (2, "")
    assert (stored(database), companies(database)) == ([], 0)


# --- A company for each customer ---------------------------------------------------------

def test_a_second_company_is_created_with_its_own_admin_and_code(database):
    """Red if the command refuses every company after the first, or counts another's admins."""
    code_from(run()[1], CREATED)

    status, output = run(company="Borealis", email="boris@example.com", name="Boris")

    assert status == 0, output
    code = code_from(output, "Created company Borealis and admin boris@example.com.")
    assert stored(database)[1] == ("Borealis", "boris@example.com", "Boris", True, True, None)
    assert companies(database) == 2
    code_from(run()[1], REISSUED)  # Acme's only admin, though there are two admins in all
    response = set_up("boris@example.com", code)
    assert response.status_code == 204, response.text
    token = token_of("boris@example.com")
    company = client.get("/me", headers=bearer(token)).json()["company"]
    assert company == "Borealis"


def test_a_company_is_found_whatever_its_case_and_the_spaces_around_it(database):
    """Red if " ACME " is taken for a company other than Acme."""
    code_from(run()[1], CREATED)

    new = code_from(run(company=" ACME ")[1], REISSUED)

    response = set_up("alice@example.com", new)
    assert response.status_code == 204, response.text
    assert run(company="  aCmE", email="mallory@example.com", name="Mallory") == (1, REFUSED)
    assert (companies(database), len(stored(database))) == (1, 1)


@pytest.mark.parametrize("email", ["admin@example.com", " BELLA@example.com "], ids=["an-admins", "anyones"])
def test_a_new_company_with_an_email_in_use_is_refused(database, email):
    """Red if a company is left behind, or the command breaks instead of saying why."""
    account("bella")  # Acme, with its admin and bella
    before = stored(database)

    assert run(company="Borealis", email=email, name="Boris") == (1, EMAIL_TAKEN)

    assert (stored(database), companies(database)) == (before, 1)


@pytest.mark.parametrize("value", [None, ""], ids=["unset", "empty"])
def test_without_the_owners_connection_the_command_creates_nothing(database, monkeypatch, value):
    """Red if the command goes on with the service's connection, or does not say what is missing."""
    if value is None:
        monkeypatch.delenv("OWNER_DATABASE_URL")
    else:
        monkeypatch.setenv("OWNER_DATABASE_URL", value)

    done = subprocess.run(arguments(), cwd=ROOT, capture_output=True, text=True, timeout=60)

    status, said, error = done.returncode, Said(done.stdout), done.stderr
    assert (status, said) == (2, ""), (status, said, error)
    assert "OWNER_DATABASE_URL is not set" in error, error
    assert (stored(database), companies(database)) == ([], 0)
