"""Acceptance check 9: requests that are made to overlap on real, separate connections.

The test holds a lock on the events table. Each request does its work and then waits, either
to write its event or for the system lock. Only when both are waiting is the table released,
so the overlap happens every time rather than by luck.
"""

import time
from concurrent.futures import ThreadPoolExecutor

import psycopg
import pytest
from psycopg.conninfo import conninfo_to_dict

from app import main
from helpers import (RISK, account, account_id, approval, approved_system, complete_draft, gaps, racing, read,
                     role_for, send, submit, verify)


def wait_until_waiting(database, count):
    """Until `count` of this test's connections are waiting on a lock."""
    name = conninfo_to_dict(database)["application_name"]
    deadline, waiting = time.monotonic() + 10, 0
    with psycopg.connect(database, autocommit=True) as watcher:
        while time.monotonic() < deadline:
            waiting = watcher.execute(
                "SELECT count(*) FROM pg_stat_activity WHERE application_name = %s AND wait_event_type = 'Lock'",
                [name]).fetchone()[0]
            if waiting >= count:
                return
            time.sleep(0.02)
    raise AssertionError(f"expected {count} requests waiting on a lock, saw {waiting}")


def race(database, *requests, lock="LOCK TABLE events IN EXCLUSIVE MODE"):
    """Send the requests one after the other while none of them can finish."""
    for request in requests:
        if len(request) > 2 and request[2]:
            account(request[2])  # made and signed in before anything is locked
            role_for(*request[:3])  # and given its role, for it cannot be given while the events are locked
    with ThreadPoolExecutor() as pool, psycopg.connect(database) as blocker, racing():
        blocker.execute(lock)
        started = []
        for count, request in enumerate(requests, start=1):
            started.append(pool.submit(send, *request, roles=False))
            wait_until_waiting(database, count)
        blocker.commit()
        return [future.result(timeout=30) for future in started]


def outcomes(responses):
    return [(r.status_code, r.json().get("code") if not r.is_success else None) for r in responses]


def test_two_approvals_give_exactly_one_success(database):
    """Red without the system lock."""
    draft = complete_draft()
    submit(draft.version)
    url = f"/versions/{draft.version}/approve"
    body = approval(draft.version)

    responses = race(database, ("POST", url, "bob", body), ("POST", url, "carol", body))

    assert outcomes(responses) == [(200, None), (409, "wrong_state")]
    assert read(draft.version)["approval"]["approved_by"] == account_id("bob")
    assert verify(draft.system)["ok"] is True


@pytest.mark.parametrize("first", ["submit", "write"])
def test_a_submit_racing_a_write_never_puts_a_gap_in_review(database, first):
    """Red without the system lock."""
    draft = complete_draft()
    requests = {
        "submit": ("POST", f"/versions/{draft.version}/submit", "alice"),
        "write": ("POST", f"/versions/{draft.version}/risks", "alice", {**RISK, "severity": None}),
    }
    order = ["submit", "write"] if first == "submit" else ["write", "submit"]

    responses = race(database, *(requests[name] for name in order))

    state, found = read(draft.version)["state"], gaps(draft.version)
    assert not (state == "in_review" and found), f"in review with gaps: {found}"
    assert outcomes(responses) == {
        "submit": [(200, None), (409, "not_draft")],
        "write": [(201, None), (409, "incomplete")],
    }[first]


def test_two_content_writes_both_succeed_and_the_chain_holds(database):
    """Red without the system lock: both would chain onto the same event."""
    draft = complete_draft()
    url = f"/versions/{draft.version}/risks"

    responses = race(database, ("POST", url, "alice", RISK), ("POST", url, "bob", RISK))

    assert outcomes(responses) == [(201, None), (201, None)]
    assert len(read(draft.version)["content"]["risks"]) == 3
    assert verify(draft.system)["ok"] is True, verify(draft.system)


def test_a_clash_the_database_catches_is_a_409(database, monkeypatch):
    """With the system lock switched off on purpose. Red if the clash handler is removed."""
    draft = approved_system()
    monkeypatch.setattr(main, "lock_system", lambda cursor, system_id: None)
    request = ("POST", f"/systems/{draft.system}/versions", "alice", {"reason": "incident"})

    responses = race(database, request, request)

    assert outcomes(responses) == [(201, None), (409, "conflict")]
