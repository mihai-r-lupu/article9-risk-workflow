"""Corrections checks 1 to 5: the history is replayed, and the database refuses what is not finite."""

import psycopg
import pytest
from psycopg.rows import dict_row

from app import content, history
from helpers import (approved_system, call, complete_draft, new_system, reopen, run_all_tests, send_back,
                     submit, approve, two_approved_versions, verify)


def sql(database, statement, *params):
    """What someone who can write to the database does. The statement must change one row."""
    with psycopg.connect(database) as connection:
        assert connection.execute(statement, params).rowcount == 1, statement


def forge(database, version_id, action, data, system_id=None):
    """Append an event the way the service would chain it, with the event triggers left on."""
    with psycopg.connect(database, row_factory=dict_row) as connection:
        cursor = connection.cursor()
        version = cursor.execute("SELECT * FROM versions WHERE id = %s", [version_id]).fetchone()
        version["system_id"] = system_id or version["system_id"]
        history.record(cursor, version, "mallory", action, data)
        return cursor.execute("SELECT max(id) AS id FROM events").fetchone()["id"]


def broken(problem):
    return {"ok": False, "problem": problem}


def impossible(event_id):
    return broken(f"Event {event_id} could not have happened at that point.")


# --- Check 1: the states the rows claim --------------------------------------------------

def test_an_approved_version_set_back_to_draft_is_reported(database):
    """Red if verify stops comparing each row's state with the replayed one."""
    draft = approved_system()
    sql(database, "UPDATE versions SET state = 'draft' WHERE id = %s", draft.version)
    sql(database, "UPDATE risks SET severity = 1 WHERE id = %s", draft.risk)

    assert verify(draft.system) == broken("Version 1 is marked draft, but its history says approved.")


def test_swapped_states_are_reported(database):
    """Red if verify stops comparing states: both rows are still approved or superseded."""
    first, second = two_approved_versions()
    sql(database, "UPDATE versions SET state = 'superseded' WHERE id = %s", second)
    sql(database, "UPDATE versions SET state = 'approved' WHERE id = %s", first.version)

    assert verify(first.system) == broken("Version 1 is marked approved, but its history says superseded.")


def test_the_state_in_review_is_named_in_words(database):
    """Red if the message shows the stored word `in_review`."""
    draft = complete_draft()
    sql(database, "UPDATE versions SET state = 'in_review' WHERE id = %s", draft.version)

    assert verify(draft.system) == broken("Version 1 is marked in review, but its history says draft.")


def test_a_version_row_without_events_is_reported(database):
    """Red if verify stops looking for rows the history never opened."""
    draft = approved_system()
    sql(database, "INSERT INTO versions (system_id, number, reason, intended_purpose, opened_by) "
                  "VALUES (%s, 2, 'incident', 'x', 'mallory')", draft.system)

    assert verify(draft.system) == broken("Version 2 has no history.")


def test_events_for_a_version_the_system_does_not_have_are_reported(database):
    """Red if verify stops looking for events without a row."""
    draft = approved_system()
    _, elsewhere = new_system()
    forge(database, elsewhere, "version_opened", {"number": 2}, system_id=draft.system)

    assert verify(draft.system) == broken("The history names a version that is not there.")


# --- Checks 2 and 3: steps that could not have happened ----------------------------------

def test_a_second_approval_forged_onto_an_approved_version_is_reported(database):
    """Red if the replay lets an approved version be approved: rows, fingerprint and chain all agree."""
    draft = approved_system()
    with psycopg.connect(database, row_factory=dict_row) as connection:
        cursor = connection.cursor()
        cursor.execute("UPDATE risks SET severity = 1 WHERE id = %s", [draft.risk])
        version = cursor.execute("SELECT * FROM versions WHERE id = %s", [draft.version]).fetchone()
        fingerprint = content.fingerprint(version, content.read(cursor, version))
        version = cursor.execute("UPDATE versions SET approved_fingerprint = %s WHERE id = %s RETURNING *",
                                 [fingerprint, draft.version]).fetchone()
    event = forge(database, draft.version, "version_approved",
                  content.plain({name: version[name] for name in history.APPROVAL_FIELDS}))

    assert verify(draft.system) == impossible(event)


def test_a_content_change_forged_onto_an_approved_version_is_reported(database):
    """Red if the replay lets content change outside a draft. The rows are left untouched."""
    draft = approved_system()
    event = forge(database, draft.version, "risk_changed", {"severity": 1})

    assert verify(draft.system) == impossible(event)


def test_a_supersede_forged_onto_the_only_approved_version_is_reported(database):
    """Red if a version may end superseded with nothing approved after it."""
    draft = approved_system()
    forge(database, draft.version, "version_superseded", {"superseded_by": 2})
    sql(database, "UPDATE versions SET state = 'superseded' WHERE id = %s", draft.version)

    assert verify(draft.system) == broken("Version 1 was superseded, but no later version was approved.")


# --- Check 4: honest histories -----------------------------------------------------------

def test_a_history_with_send_backs_and_two_approvals_verifies():
    """Red if the replay refuses any one of the six moves a version really makes."""
    draft = complete_draft()
    submit(draft.version)
    send_back(draft.version)
    call("PATCH", f"/risks/{draft.risk}", "alice", {"severity": 5})
    submit(draft.version)
    approve(draft.version)
    second = reopen(draft.system)["id"]
    run_all_tests(second)
    submit(second)
    send_back(second)
    submit(second)
    approve(second, "carol")
    third = reopen(draft.system)["id"]

    answer = verify(draft.system)

    assert answer["ok"] is True, answer
    assert call("GET", f"/versions/{third}")["state"] == "draft"


# --- Check 5: what no request can send but SQL can ---------------------------------------

NUMBERS, TIMES = ("NaN", "Infinity", "-Infinity"), ("infinity", "-infinity")
NOT_FINITE = [
    (table, column, value)
    for table, column, values in [
        ("tests", "threshold", NUMBERS), ("runs", "value", NUMBERS), ("runs", "run_at", TIMES),
        ("runs", "recorded_at", TIMES), ("tests", "pass_mark_set_at", TIMES),
        ("versions", "approved_at", TIMES), ("versions", "next_review_date", TIMES),
    ]
    for value in values
]


@pytest.mark.parametrize("table, column, value", NOT_FINITE)
def test_the_database_refuses_a_number_or_time_that_is_not_finite(database, table, column, value):
    """Red if the column's CHECK is dropped from schema.sql."""
    approved_system()

    with psycopg.connect(database) as connection:
        with pytest.raises(psycopg.errors.CheckViolation) as refusal:
            connection.execute(f"UPDATE {table} SET {column} = '{value}'")

    assert refusal.value.diag.constraint_name == f"{table}_{column}_check"


@pytest.mark.parametrize("value", TIMES)
def test_the_database_refuses_an_event_without_a_finite_time(database, value):
    """Red if the CHECK on events.at is dropped. Events cannot be updated, so one is inserted."""
    draft = approved_system()

    with psycopg.connect(database) as connection:
        with pytest.raises(psycopg.errors.CheckViolation) as refusal:
            connection.execute(
                "INSERT INTO events (system_id, version_id, actor, action, data, at, previous_hash, hash) "
                f"VALUES (%s, %s, 'mallory', 'x', '{{}}', '{value}', 'x', 'x')", [draft.system, draft.version])

    assert refusal.value.diag.constraint_name == "events_at_check"
