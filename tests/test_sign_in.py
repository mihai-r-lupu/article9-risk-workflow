"""Sign-in checks 1, 2, 3, 5 and 9: which requests get in, with which token and which password."""

import base64
import json
import re
import threading
from concurrent.futures import ThreadPoolExecutor, wait
from datetime import timedelta

import argon2
import pytest
from fastapi.routing import iter_route_contexts

from app import accounts
from app.main import app
from helpers import (PASSWORD, account, bearer, call, client, client_at, counted_checks, create_account, refused,
                     rows, send, set_up, sign_in, sql, token_of)
from test_concurrency import outcomes, race

# The last two take a monitoring key, not a token: test_monitoring check 2.
OPEN = {("POST", "/sign-in"), ("POST", "/accounts/setup"),
        ("POST", "/monitoring/results"), ("POST", "/monitoring/incidents")}
DOCUMENTATION = {"/docs", "/docs/oauth2-redirect", "/redoc", "/openapi.json"}
FAILED = {"code": "sign_in_failed",
          "message": "Sign-in failed: the email or password is wrong, or this account cannot sign in."}
SIGN_IN_FIRST = {"code": "unauthenticated", "message": "Sign in first."}
COMMON = {"code": "common_password",
          "message": "This password is on a list of common passwords. Choose another."}


def me(token):
    return client.get("/me", headers=bearer(token))


def alice_email():
    return account("alice")["email"]


# --- Check 1: every route but the open ones asks for a live token ------------------------

def closed_routes():
    """From the app's own route table, so that a route added later is here too."""
    return [(method, re.sub(r"\{[^}]+\}", "999999", route.path))
            for route in iter_route_contexts(app.routes) for method in sorted(route.methods - {"HEAD"})
            if route.path not in DOCUMENTATION and (method, route.path) not in OPEN]


def no_header(database):
    return {}


def another_scheme(database):
    return {"Authorization": f"Token {account('alice')['token']}"}


def unknown_token(database):
    return bearer("not-a-token")


def signed_out(database):
    token = account("alice")["token"]
    assert client.post("/sign-out", headers=bearer(token)).status_code == 204
    return bearer(token)


def aged(database, column, age):
    who = account("alice")
    sql(database, f"UPDATE tokens SET {column} = now() - %s WHERE account_id = %s", age, who["id"])
    return bearer(who["token"])


def idle_over_an_hour(database):
    return aged(database, "last_used_at", timedelta(hours=1, seconds=1))


def over_ten_hours_old_though_used(database):
    return aged(database, "created_at", timedelta(hours=10, seconds=1))


def disabled_account(database):
    who = account("alice")
    sql(database, "UPDATE accounts SET disabled_at = now() WHERE id = %s", who["id"])  # its token left as it was
    return bearer(who["token"])


CREDENTIALS = [no_header, another_scheme, unknown_token, signed_out, idle_over_an_hour,
               over_ten_hours_old_though_used, disabled_account]


@pytest.mark.parametrize("credentials", CREDENTIALS, ids=[c.__name__ for c in CREDENTIALS])
def test_every_closed_route_asks_for_a_live_token(database, credentials):
    """Red if a route is left open, or this way of not being signed in is let through."""
    headers = credentials(database)
    routes = closed_routes()
    assert {("GET", "/systems"), ("GET", "/me"), ("POST", "/sign-out")} <= set(routes)

    for method, url in routes:
        response = client.request(method, url, headers=headers)
        body = response.json() if response.content else None
        seen = (response.status_code, body, response.headers.get("WWW-Authenticate"))
        assert seen == (401, SIGN_IN_FIRST, "Bearer"), f"{method} {url}: {seen}"


@pytest.mark.parametrize("column, age", [
    ("last_used_at", timedelta(minutes=59)), ("created_at", timedelta(hours=9, minutes=59)),
], ids=["idle-under-an-hour", "under-ten-hours-old"])
def test_a_token_within_both_times_still_works(database, column, age):
    """Red if either time is shorter than stated."""
    headers = aged(database, column, age)

    assert client.get("/me", headers=headers).status_code == 200


def test_using_a_token_moves_its_idle_time_on(database):
    """Red if a use is not noted: the token would then end an hour after sign-in."""
    headers = aged(database, "last_used_at", timedelta(minutes=59))
    client.get("/me", headers=headers)

    assert rows(database, "SELECT now() - last_used_at < interval '1 minute' FROM tokens "
                          "WHERE account_id = %s", account("alice")["id"]) == [(True,)]


def test_two_reads_with_one_token_at_the_same_moment_both_answer(database):
    """Red if the token's use is noted inside the read's snapshot."""
    request = ("GET", "/systems", "alice")

    responses = race(database, request, request, lock="LOCK TABLE systems IN ACCESS EXCLUSIVE MODE")

    assert outcomes(responses) == [(200, None), (200, None)]


# --- Check 2: tokens ---------------------------------------------------------------------

def test_each_sign_in_gives_a_new_long_token_that_is_not_stored(database):
    """Red if a token is reused, is shorter than 128 bits, or is stored as sent."""
    first, second = token_of(alice_email()), token_of(alice_email())

    assert first != second
    stored = str(rows(database, "SELECT t::text FROM tokens t"))
    for token in (first, second):
        assert len(base64.urlsafe_b64decode(token + "==")) >= 16
        assert token not in stored, "a token is in the database as sent"


def test_sign_out_ends_only_its_own_token():
    """Red if sign-out ends nothing, or ends every token of the account."""
    kept, ended = account("alice")["token"], token_of(alice_email())

    assert client.post("/sign-out", headers=bearer(ended)).status_code == 204

    assert (me(ended).status_code, me(kept).status_code) == (401, 200)


def test_a_sign_in_sent_with_a_live_token_ends_that_token():
    """Red if the token sent with a sign-in is ignored."""
    old = account("alice")["token"]

    new = sign_in(alice_email(), headers=bearer(old)).json()["token"]

    assert (me(old).status_code, me(new).status_code) == (401, 200)


def test_a_failed_sign_in_ends_nothing():
    """Red if the token sent is ended before the password is checked."""
    old = account("alice")["token"]

    assert sign_in(alice_email(), "not her password", headers=bearer(old)).status_code == 401

    assert me(old).status_code == 200


def test_an_email_signs_in_whatever_its_case():
    """Red if emails are looked up as typed."""
    account("alice")

    assert sign_in("  ALICE@Example.COM ").status_code == 200


# --- Check 3: failed sign-ins look the same ----------------------------------------------

def unknown_email():
    account("alice")
    return "nobody@example.com", PASSWORD


def wrong_password():
    return alice_email(), "not her password"


def disabled_with_its_right_password():
    who = account("alice")
    call("POST", f"/accounts/{who['id']}/disable", "admin")
    return who["email"], PASSWORD


def no_password_yet():
    account("admin")
    return create_account("new")["email"], PASSWORD


CANNOT = [unknown_email, wrong_password, disabled_with_its_right_password, no_password_yet]


@pytest.mark.parametrize("case", CANNOT, ids=[c.__name__ for c in CANNOT])
def test_every_failed_sign_in_gets_the_same_answer_after_one_check(monkeypatch, case):
    """Red if a case skips the password check, runs two, uses weaker settings, or answers differently."""
    email, password = case()
    checked = counted_checks(monkeypatch)

    response = sign_in(email, password)

    assert (response.status_code, response.json()) == (401, FAILED)
    assert len(checked) == 1, f"{len(checked)} password checks"
    assert argon2.extract_parameters(checked[0]) == argon2.extract_parameters(accounts.HASHER.hash("any"))


# --- Check 5: passwords ------------------------------------------------------------------

def new_account(name="new"):
    account("admin")
    return create_account(name)


@pytest.mark.parametrize("password, status", [
    ("Q7#lm2!", 422), ("Q7#lm2!x", 204), ("k" * 64, 204), ("m" * 1024, 204), ("n" * 1025, 422),
], ids=["7", "8", "64", "1024", "1025"])
def test_a_password_has_from_8_to_1024_characters(password, status):
    """Red if either bound moves."""
    created = new_account()

    assert set_up(created["email"], created["setup_code"], password).status_code == status
    assert sign_in(created["email"], password).status_code == (200 if status == 204 else 401)


def test_a_password_is_kept_and_checked_exactly_as_typed():
    """Red if a password is trimmed or case-folded, at setup, at sign-in or at a change."""
    created = new_account()
    first, second = "  Pass Phrase ", " Other Phrase  "
    assert set_up(created["email"], created["setup_code"], first).status_code == 204

    assert [sign_in(created["email"], typed).status_code for typed in ("Pass Phrase", "  pass phrase ", first)] == [
        401, 401, 200]

    headers = bearer(token_of(created["email"], first))
    body = {"current_password": first, "new_password": second}
    assert client.post("/me/password", json=body, headers=headers).status_code == 200
    assert [sign_in(created["email"], typed).status_code for typed in (second.strip(), second)] == [401, 200]


@pytest.mark.parametrize("password", ["password123", "PassWord123"], ids=["as-listed", "another-case"])
def test_a_common_password_is_refused_at_setup_and_leaves_the_code_usable(password):
    """Red without the list, if it is matched case by case, or if the refusal uses the code up."""
    created = new_account()

    response = set_up(created["email"], created["setup_code"], password)

    body = response.json() if response.content else None
    assert (response.status_code, body) == (422, COMMON), f"setup answered {response.status_code} {body}"
    assert set_up(created["email"], created["setup_code"]).status_code == 204


@pytest.mark.parametrize("password", ["password123", "PassWord123"], ids=["as-listed", "another-case"])
def test_a_common_password_is_refused_at_a_change(password):
    """Red if a change does not look at the list."""
    answer = refused(422, "common_password", "POST", "/me/password", "alice",
                     {"current_password": PASSWORD, "new_password": password})

    assert answer == COMMON
    assert sign_in(alice_email()).status_code == 200


def test_the_list_holds_at_least_3000_passwords_of_8_or_more_characters():
    """Red if the file is cut down."""
    assert sum(len(password) >= 8 for password in accounts.COMMON) >= 3000


def unwritable(url, **fields):
    return url, fields


@pytest.mark.parametrize("url, fields", [
    unwritable("/sign-in", email="a@example.com", password="abcdefgh\ud800"),
    unwritable("/sign-in", email="a\ud800@example.com", password="x"),
    unwritable("/sign-in", email="a\x00@example.com", password="x"),
    unwritable("/accounts/setup", email="a@example.com", setup_code="c", password="abcdefgh\ud800"),
    unwritable("/accounts/setup", email="a@example.com", setup_code="c\ud800", password="long enough"),
    unwritable("/accounts/setup", email="a\x00@example.com", setup_code="c", password="long enough"),
    unwritable("/me/password", current_password="abcdefgh\ud800", new_password="long enough"),
    unwritable("/me/password", current_password="x", new_password="abcdefgh\ud800"),
    unwritable("/accounts", email="a\ud800@example.com", name="n", admin=False),
    unwritable("/accounts", email="a@example.com", name="n\ud800", admin=False),
    unwritable("/accounts", email="a\x00@example.com", name="n", admin=False),
    unwritable("/accounts", email="a@example.com", name="n\x00", admin=False),
], ids=["sign-in-password", "sign-in-email", "sign-in-email-nul", "setup-password", "setup-code", "setup-email-nul",
        "current-password", "new-password", "new-email", "new-name", "new-email-nul", "new-name-nul"])
def test_text_that_cannot_be_stored_or_hashed_is_a_422(url, fields):
    """Red if such text reaches the hashing or the database unchecked."""
    headers = {**bearer(account("admin")["token"]), "Content-Type": "application/json"}
    body = json.dumps(fields).encode("ascii")  # sends the surrogate as \udXXX, as a client could

    response = client.post(url, content=body, headers=headers)

    assert (response.status_code, response.json()["code"]) == (422, "invalid_input"), response.text


@pytest.mark.parametrize("fields", [{"email": "no-at-sign", "name": "n"}, {"email": "a@example.com", "name": "  "}],
                         ids=["email-without-at", "blank-name"])
def test_an_account_needs_an_email_with_at_and_a_name(fields):
    """Red if either rule is dropped."""
    refused(422, "invalid_input", "POST", "/accounts", "admin" if account() else None, {**fields, "admin": False})


def test_the_stored_hash_is_argon2id_at_least_at_owasps_settings(database):
    """Red with weaker settings, or another algorithm."""
    who = account("alice")

    (stored,), = rows(database, "SELECT password_hash FROM accounts WHERE id = %s", who["id"])

    settings = argon2.extract_parameters(stored)
    assert settings.type == argon2.Type.ID
    assert (settings.memory_cost >= 19 * 1024, settings.time_cost >= 2, settings.parallelism >= 1) == (
        True, True, True), settings


# --- Check 9: changing a password --------------------------------------------------------

NEXT = {"current_password": PASSWORD, "new_password": "the passphrase after this one"}


def test_a_change_ends_every_sign_in_and_returns_a_new_token():
    """Red if any earlier token survives, or the password is not changed."""
    tokens = [account("alice")["token"], token_of(alice_email())]

    new = call("POST", "/me/password", "alice", NEXT)["token"]

    assert [me(token).status_code for token in tokens] == [401, 401]
    assert me(new).status_code == 200
    assert (sign_in(alice_email()).status_code, sign_in(alice_email(), NEXT["new_password"]).status_code) == (401, 200)


def test_a_wrong_current_password_changes_nothing():
    """Red if the current password is not checked."""
    answer = refused(403, "wrong_password", "POST", "/me/password", "alice",
                     {**NEXT, "current_password": "not her password"})

    assert answer == {"code": "wrong_password", "message": "Your current password is wrong."}
    assert send("GET", "/me", "alice").status_code == 200
    assert sign_in(alice_email()).status_code == 200


def test_a_sign_in_with_the_old_password_cannot_outlast_a_change(monkeypatch):
    """Red if a change does not wait for a sign-in that has checked the old password."""
    email = alice_email()
    checked, go_on, real = threading.Event(), threading.Event(), accounts.password_matches

    def held(stored, password):
        right = real(stored, password)
        if not checked.is_set():  # only the first, which is the sign-in
            checked.set()
            go_on.wait(10)
        return right

    monkeypatch.setattr(accounts, "password_matches", held)
    with ThreadPoolExecutor() as pool:
        signing = pool.submit(sign_in, email, PASSWORD, client_at("10.0.0.2"))
        assert checked.wait(10)
        changing = pool.submit(send, "POST", "/me/password", "alice", NEXT)
        wait([changing], timeout=2)  # it has to wait for the sign-in; without that it is done by now
        go_on.set()
        assert changing.result(timeout=30).status_code == 200

    assert me(signing.result(timeout=30).json()["token"]).status_code == 401, "the old password is still signed in"
