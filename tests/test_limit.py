"""Sign-in check 4: the limit on failed sign-ins."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import psycopg
import pytest

from app import db
from helpers import (PASSWORD, account, bearer, client, client_at, command, counted_checks, set_up, sign_in, sql)
from test_concurrency import wait_until_waiting

BLOCKED = {"code": "too_many_failures", "message": "Too many failed sign-ins from here. Try again later."}
ELSEWHERE = "203.0.113.9"


class Clock:
    """The service's clock, moved by hand."""

    def __init__(self):
        self.at = datetime.now(timezone.utc)

    def __call__(self):
        return self.at

    def on(self, seconds):
        self.at += timedelta(seconds=seconds)


@pytest.fixture
def clock(monkeypatch):
    clock = Clock()
    monkeypatch.setattr(db, "now", clock)
    return clock


def alice_email():
    return account("alice")["email"]


def fail(email, times=1, via=client):
    for _ in range(times):
        response = sign_in(email, "not the password", via)
        assert response.status_code == 401, f"{email}: {response.status_code} {response.text}"


def blocked(response):
    """The seconds the answer says to wait; red when it is not the limit's refusal."""
    assert (response.status_code, response.json()) == (429, BLOCKED), f"{response.status_code} {response.text}"
    return int(response.headers["Retry-After"])


def oldest_failure_is_now_fifteen_minutes_old(database):
    sql(database, "UPDATE sign_in_failures SET at = now() - interval '15 minutes' "
                  "WHERE id = (SELECT id FROM sign_in_failures ORDER BY at LIMIT 1)")


def test_after_5_failures_for_an_email_the_6th_try_is_refused_without_a_check(monkeypatch):
    """Red without the limit per email, or if a blocked try still checks the password."""
    email = alice_email()
    fail(email, 5)
    checked = counted_checks(monkeypatch)

    seconds = blocked(sign_in(email, PASSWORD))

    assert checked == []
    assert 890 <= seconds <= 900


def test_retry_after_is_the_seconds_left_rounded_up(clock):
    """Red if the wait is counted from the wrong failure, rounded down, or can be 0."""
    email = alice_email()
    for _ in range(5):
        fail(email)
        clock.on(10)  # failures at 0, 10, 20, 30 and 40 seconds

    clock.on(50.5)  # 100.5 seconds after the first
    assert blocked(sign_in(email)) == 800  # 900 - 100.5 = 799.5

    clock.on(799.3)  # 0.2 seconds before the first is 15 minutes old
    assert blocked(sign_in(email)) == 1

    clock.on(0.2)
    assert sign_in(email).status_code == 200


def test_when_both_rules_block_the_wait_is_the_later_one(clock):
    """Red if the earlier of the two times is given."""
    email = alice_email()
    for number in range(15):
        fail(f"nobody{number}@example.com")
    clock.on(100)
    fail(email, 5)  # 20 from this address now, the oldest 100 seconds ago

    assert blocked(sign_in(email)) == 900  # this email waits longer than the address, which waits 800
    assert blocked(sign_in("someone-new@example.com")) == 800


def test_the_oldest_failure_stops_counting_after_15_minutes(database):
    """Red if old failures count for ever, or the tries refused meanwhile are counted too."""
    email = alice_email()
    fail(email, 5)
    for _ in range(10):
        blocked(sign_in(email))

    oldest_failure_is_now_fifteen_minutes_old(database)

    assert sign_in(email).status_code == 200


def test_emails_are_counted_whatever_their_case():
    """Red if emails are counted as typed."""
    account("alice")
    for typed in ("ALICE@example.com", "Alice@example.com", "alice@EXAMPLE.com", " aLiCe@example.com ",
                  "alicE@Example.Com"):
        fail(typed)

    blocked(sign_in("alice@example.com"))


def test_the_same_email_from_another_address_is_not_affected():
    """Red if the count is per email alone: anyone could then lock the owner out."""
    email = alice_email()
    fail(email, 5)

    assert sign_in(email, via=client_at(ELSEWHERE)).status_code == 200


def test_after_20_failures_from_one_address_no_email_may_try_there():
    """Red without the limit per address, or if it is not at 20."""
    email = alice_email()
    for number in range(20):
        fail(f"nobody{number}@example.com")

    blocked(sign_in(email))
    assert sign_in(email, via=client_at(ELSEWHERE)).status_code == 200


def test_successful_sign_ins_are_not_counted():
    """Red if every try is counted."""
    email = alice_email()

    assert [sign_in(email).status_code for _ in range(8)] == [200] * 8


def test_successful_password_changes_are_not_counted():
    """Red if a change that succeeds is counted."""
    token, current = account("alice")["token"], PASSWORD
    for number in range(7):
        new = f"another passphrase number {number}"
        response = client.post("/me/password", json={"current_password": current, "new_password": new},
                               headers=bearer(token))
        assert response.status_code == 200, f"change {number + 1}: {response.status_code} {response.text}"
        token, current = response.json()["token"], new


def test_wrong_current_passwords_are_limited_too(monkeypatch):
    """Red if a password change is not held to the limit, or checks the password first."""
    who = account("alice")

    def change(current):
        return client.post("/me/password", json={"current_password": current, "new_password": "a new passphrase here"},
                           headers=bearer(who["token"]))

    assert [change("not her password").status_code for _ in range(5)] == [403] * 5
    checked = counted_checks(monkeypatch)

    blocked(change(PASSWORD))

    assert checked == []
    blocked(sign_in(who["email"]))  # one count for the email at this address
    assert sign_in(who["email"], via=client_at(ELSEWHERE)).status_code == 200


def test_setup_tries_are_neither_counted_nor_limited():
    """Red if a wrong setup code is counted."""
    said = command("--company", "Acme", "--email", "first@example.com", "--name", "First")[1]
    for _ in range(25):
        assert set_up("first@example.com", "not the code").status_code == 401

    assert set_up("first@example.com", said.split()[-1]).status_code == 204
    assert sign_in("first@example.com").status_code == 200


def test_of_20_wrong_tries_at_once_at_most_5_passwords_are_checked(database, monkeypatch):
    """Red if tries made at the same moment are counted after they are all checked."""
    email = alice_email()
    checked = counted_checks(monkeypatch)

    with ThreadPoolExecutor(max_workers=20) as pool, psycopg.connect(database) as blocker:
        blocker.execute("LOCK TABLE sign_in_failures IN SHARE MODE")  # no failure can be written yet
        tries = [pool.submit(sign_in, email, "not the password") for _ in range(20)]
        wait_until_waiting(database, 20)
        blocker.commit()
        statuses = sorted(one.result(timeout=60).status_code for one in tries)

    assert len(checked) == 5, f"{len(checked)} passwords were checked"
    assert statuses == [401] * 5 + [429] * 15
