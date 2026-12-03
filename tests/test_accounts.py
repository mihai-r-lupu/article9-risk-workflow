"""Sign-in checks 6, 8, 10 and 11: setup codes, what an admin does, and who did what."""

import base64
from datetime import timedelta

import psycopg
import pytest

from helpers import (PASSWORD, account, account_id, approval, approve, bearer, call, client, complete_draft,
                     create_account, events, forge_approver, named, read, refused, rows, send, set_up, sign_in, sql,
                     submit, verify)
from test_concurrency import outcomes, race

SETUP_FAILED = {"code": "setup_failed",
                "message": "The email or setup code is wrong, or the code can no longer be used."}
UNKNOWN = {"code": "not_found", "message": "Unknown account."}


def new_account(name="new", **changes):
    account("admin")
    return create_account(name, **changes)


def new_code(of):
    return send("POST", f"/accounts/{of}/setup-code", "admin")


def disable(of):
    return send("POST", f"/accounts/{of}/disable", "admin")


def listed():
    return {entry["id"]: entry for entry in call("GET", "/accounts", "admin")}


def failed_setup(email, code, password="another passphrase entirely"):
    response = set_up(email, code, password)
    body = response.json() if response.content else None
    assert (response.status_code, body) == (401, SETUP_FAILED), f"setup answered {response.status_code} {body}"


# --- Check 6: setup codes ----------------------------------------------------------------

def test_a_setup_code_is_long_random_stored_only_as_a_hash_and_valid_7_days(database):
    """Red if the code is short or reused, is stored as sent, or lives longer or shorter."""
    first, second = new_account("one"), new_account("two")

    assert first["setup_code"] != second["setup_code"]
    assert len(base64.urlsafe_b64decode(first["setup_code"] + "==")) >= 16
    assert first["setup_code"] not in str(rows(database, "SELECT a::text FROM accounts a"))
    (lasts,), = rows(database, "SELECT setup_code_expires_at - created_at FROM accounts WHERE id = %s", first["id"])
    assert abs(lasts - timedelta(days=7)) < timedelta(minutes=1), lasts


def test_a_setup_code_works_once_and_is_gone_afterwards(database):
    """Red if a used code can be used again."""
    created = new_account()
    assert set_up(created["email"], created["setup_code"]).status_code == 204

    failed_setup(created["email"], created["setup_code"])

    assert sign_in(created["email"]).status_code == 200
    assert rows(database, "SELECT setup_code_hash, setup_code_expires_at FROM accounts WHERE id = %s",
                created["id"]) == [(None, None)]


def test_an_expired_setup_code_fails(database):
    """Red if a code never expires."""
    created = new_account()
    sql(database, "UPDATE accounts SET setup_code_expires_at = now() - interval '1 second' WHERE id = %s",
        created["id"])

    failed_setup(created["email"], created["setup_code"])


def test_a_new_setup_code_replaces_the_old_one():
    """Red if the earlier code still works."""
    created = new_account()
    replaced = new_code(created["id"]).json()["setup_code"]

    failed_setup(created["email"], created["setup_code"])

    assert set_up(created["email"], replaced).status_code == 204


def test_a_disabled_accounts_setup_code_fails():
    """Red if a disabled account can still choose a password."""
    created = new_account()
    assert disable(created["id"]).status_code == 200

    failed_setup(created["email"], created["setup_code"])


@pytest.mark.parametrize("email, code", [("other@example.com", None), (None, "not-the-code")],
                         ids=["wrong-email", "wrong-code"])
def test_a_wrong_email_or_code_gets_the_same_answer(email, code):
    """Red if the code is not tied to its account."""
    created, other = new_account(), new_account("other")

    failed_setup(email or created["email"], code or created["setup_code"])


def test_of_two_setups_with_one_code_at_once_one_succeeds(database):
    """Red if the code is only looked at before it is used."""
    created = new_account()
    request = ("POST", "/accounts/setup", None,
               {"email": created["email"], "setup_code": created["setup_code"], "password": PASSWORD})

    responses = race(database, request, request, lock="LOCK TABLE accounts IN SHARE MODE")

    assert sorted(outcomes(responses)) == [(204, None), (401, "setup_failed")]  # either may win


def test_a_code_never_changes_a_password_that_was_chosen(database):
    """Red if setup does not ask that the account has no password."""
    who = account("alice")
    planted = "a-code-someone-wrote-into-the-database"
    sql(database, "UPDATE accounts SET setup_code_hash = encode(sha256(%s::bytea), 'hex'), "
                  "setup_code_expires_at = now() + interval '1 day' WHERE id = %s", planted, who["id"])

    failed_setup(who["email"], planted)

    assert sign_in(who["email"]).status_code == 200


def test_no_new_code_for_a_disabled_account_or_one_with_a_password():
    """Red if either refusal is dropped, or the order of the two changes."""
    created, who = new_account(), account("alice")

    assert outcomes([new_code(who["id"])]) == [(409, "password_already_set")]
    assert disable(who["id"]).status_code == 200
    assert disable(created["id"]).status_code == 200
    # alice is disabled and has a password: disabled is said first
    assert [r.json() for r in (new_code(who["id"]), new_code(created["id"]))] == [
        {"code": "account_disabled", "message": "This account is disabled."}] * 2


# --- Check 8: admin actions --------------------------------------------------------------

ADMIN_ACTIONS = [
    ("/accounts", {"email": "x@example.com", "name": "X", "admin": False}),
    ("/accounts", {"email": "no-at-sign"}),  # refused as not an admin before its body is looked at
    ("/accounts/{other}/setup-code", None),
    ("/accounts/999999/setup-code", None),
    ("/accounts/{other}/disable", None),
    ("/accounts/999999/disable", None),
]


@pytest.mark.parametrize("url, body", ADMIN_ACTIONS, ids=[
    "create", "create-invalid", "setup-code", "setup-code-unknown", "disable", "disable-unknown"])
def test_only_an_admin_manages_accounts(url, body):
    """Red if the action does not ask for an admin first."""
    other = account_id("bob")

    answer = refused(403, "admin_only", "POST", url.format(other=other), "alice", body)

    assert answer == {"code": "admin_only", "message": "Only an admin can do this."}
    assert listed()[other]["disabled_at"] is None


@pytest.mark.parametrize("url", ["/accounts/999999/setup-code", "/accounts/999999/disable"])
def test_an_unknown_account_is_a_404(url):
    """Red if an unknown id is not refused."""
    account("admin")

    assert refused(404, "not_found", "POST", url, "admin") == UNKNOWN


def test_an_email_is_taken_in_any_case():
    """Red if emails are unique only as typed."""
    account("alice")

    answer = refused(409, "email_taken", "POST", "/accounts", "admin",
                     {"email": " Alice@Example.COM ", "name": "Alice Too", "admin": False})

    assert answer == {"code": "email_taken", "message": "An account with this email already exists."}


def test_of_two_accounts_created_for_one_email_at_once_one_is_made(database):
    """Red if the second is answered by the database's own duplicate refusal."""
    request = ("POST", "/accounts", "admin", {"email": "new@example.com", "name": "New", "admin": False})
    account("admin")

    responses = race(database, request, request, lock="LOCK TABLE accounts IN SHARE MODE")

    assert sorted(outcomes(responses)) == [(201, None), (409, "email_taken")]  # either may win


def test_nobody_disables_their_own_account():
    """Red if the own-account rule is dropped."""
    admin = account("admin")

    answer = refused(409, "own_account", "POST", f"/accounts/{admin['id']}/disable", "admin")

    assert answer == {"code": "own_account", "message": "You cannot disable your own account."}


def test_disabling_an_account_ends_its_sign_ins_at_once(database):
    """Red if a disabled account's tokens go on working, or are left as live in the database."""
    who = account("alice")
    second = sign_in(who["email"]).json()["token"]

    done = disable(who["id"]).json()

    assert (done["disabled_by"], done["disabled_at"] is None) == (account_id("admin"), False)
    assert [client.get("/me", headers=bearer(token)).status_code for token in (who["token"], second)] == [401, 401]
    assert rows(database, "SELECT count(*) FROM tokens WHERE account_id = %s AND ended_at IS NULL", who["id"]) == [(0,)]
    assert sign_in(who["email"]).status_code == 401
    refused(409, "account_disabled", "POST", f"/accounts/{who['id']}/disable", "admin")


def active_admins(database):
    return rows(database, "SELECT count(*) FROM accounts WHERE admin AND disabled_at IS NULL")[0][0]


def test_two_admins_disabling_each_other_at_once_leave_one(database):
    """Red without the lock between disables, or if the one who waited is not read again."""
    first, second = account("admin"), named("second", "Second", admin=True)

    responses = race(database,
                     ("POST", f"/accounts/{second['id']}/disable", "admin"),
                     ("POST", f"/accounts/{first['id']}/disable", "second"),
                     lock="LOCK TABLE accounts IN SHARE MODE")

    assert outcomes(responses) == [(200, None), (401, "unauthenticated")]
    assert active_admins(database) == 1


def test_a_ring_of_three_disables_at_once_leaves_an_admin(database):
    """Red without the lock between disables: all three would be disabled."""
    first, second, third = account("admin"), named("second", "Second", admin=True), named("third", "Third", admin=True)

    responses = race(database,
                     ("POST", f"/accounts/{second['id']}/disable", "admin"),
                     ("POST", f"/accounts/{third['id']}/disable", "second"),
                     ("POST", f"/accounts/{first['id']}/disable", "third"),
                     lock="LOCK TABLE accounts IN SHARE MODE")

    assert {status for status, _ in outcomes(responses)} <= {200, 401}, outcomes(responses)
    assert active_admins(database) >= 1


def test_accounts_are_listed_with_who_made_and_disabled_them_and_whether_they_have_a_password():
    """Red if a disabled account drops out of the list, or a field is wrong."""
    admin, alice = account("admin"), account("alice")
    waiting = new_account("new")
    disable(alice["id"])

    entries = listed()

    assert sorted(entries) == [admin["id"], alice["id"], waiting["id"]]
    assert set(entries[alice["id"]]) == {"id", "email", "name", "admin", "created_by", "created_at",
                                         "disabled_by", "disabled_at", "password_chosen"}
    assert [(e["name"], e["admin"], e["created_by"], e["disabled_by"], e["password_chosen"])
            for _, e in sorted(entries.items())] == [
        ("admin", True, None, None, True),
        ("alice", False, admin["id"], admin["id"], True),
        ("new", False, admin["id"], None, False),
    ]


def test_every_signed_in_account_reads_its_own_and_its_companys():
    """Red if reading accounts asks for an admin, or /me leaves out the company."""
    who = account("alice")

    mine = call("GET", "/me", "alice")

    assert (mine["id"], mine["email"], mine["name"], mine["admin"], mine.get("company")) == (
        who["id"], who["email"], "alice", False, "Acme")
    assert who["id"] in [entry["id"] for entry in call("GET", "/accounts", "alice")]


# --- Check 10: accounts, not names -------------------------------------------------------

def two_bobs():
    return named("bob-1", "Bob"), named("bob-2", "Bob")


def test_two_accounts_with_one_name_are_two_people(database):
    """Red if the approver rule compares names."""
    first, second = two_bobs()
    refused_draft = complete_draft("bob-1")
    submit(refused_draft.version, "bob-1")
    forge_approver(database, refused_draft.version, "bob-1")  # so the "worked on it" rule is what refuses
    url = f"/versions/{refused_draft.version}/approve"
    refused(403, "approver_conflict", "POST", url, "bob-1", approval(refused_draft.version))
    draft = complete_draft("bob-1")  # the forged role is rightly reported: the approval gets a system of its own
    submit(draft.version, "bob-1")

    approve(draft.version, "bob-2")

    assert read(draft.version)["approval"]["approved_by"] == second["id"]
    assert verify(draft.system)["ok"] is True
    by_whom = {(e["action"], e["actor"], e["actor_name"]) for e in events(draft.system)}
    assert ("version_submitted", first["id"], "Bob") in by_whom  # the helpers' admin records the system now
    assert ("version_approved", second["id"], "Bob") in by_whom


@pytest.mark.parametrize("column", ["actor", "actor_name"])
def test_an_events_account_and_name_are_both_under_its_hash(database, column):
    """Red if that column is left out of the hash."""
    first, second = two_bobs()
    draft = complete_draft("bob-1")
    assert verify(draft.system)["ok"] is True
    value = second["id"] if column == "actor" else "Robert"

    with psycopg.connect(database) as connection:
        connection.execute("ALTER TABLE events DISABLE TRIGGER USER")
        changed = connection.execute(
            f"UPDATE events SET {column} = %s WHERE id = (SELECT min(id) FROM events)", [value])
        assert changed.rowcount == 1

    answer = verify(draft.system)
    assert answer["ok"] is False and "does not match its hash" in answer["problem"], answer


def test_an_approver_disabled_later_stays_on_the_approval():
    """Red if disabling an account takes its name off what it did, or faults the history."""
    first, second = two_bobs()
    draft = complete_draft("bob-1")
    submit(draft.version, "bob-1")
    approve(draft.version, "bob-2")

    assert disable(second["id"]).status_code == 200

    assert read(draft.version)["approval"]["approved_by"] == second["id"]
    assert (events(draft.system)[-1]["actor"], events(draft.system)[-1]["actor_name"]) == (second["id"], "Bob")
    assert verify(draft.system)["ok"] is True
    assert listed()[second["id"]]["name"] == "Bob"


def test_a_name_in_a_header_means_nothing():
    """Red if X-Actor names anyone."""
    who = account("admin")  # only an admin records a system
    body = {"name": "CV ranking", "intended_purpose": "Rank job applications"}

    unsigned = client.post("/systems", json=body, headers={"X-Actor": "admin"})
    made = client.post("/systems", json=body, headers={**bearer(who["token"]), "X-Actor": "mallory"})

    assert (unsigned.status_code, made.status_code) == (401, 201)
    assert [(e["actor"], e["actor_name"]) for e in events(made.json()["id"])] == [(who["id"], "admin")]


# --- Check 11: no answer carries a secret ------------------------------------------------

def test_answers_about_accounts_carry_no_secret():
    """Red if an account is answered with its hash or code: the scan in helpers reads every answer."""
    waiting = new_account("new")  # a code is outstanding

    for url in ("/accounts", "/me"):
        call("GET", url, "alice")
        call("GET", url, "admin")
    assert new_code(waiting["id"]).status_code == 200
    assert disable(waiting["id"]).status_code == 200
