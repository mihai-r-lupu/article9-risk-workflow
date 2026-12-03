"""Round 2, checks 1 to 3: the history check holds every signed-off version to the sign-off rules.

`approve_by_sql` approves a version the way someone with write access to the database would: it
fills the approval fields and chains the event. Unless a test says otherwise the fields follow
every rule, so that each test breaks exactly one. Check 2's scan of every honest approval sits in
`helpers.signed_off_verifies`.
"""

import os
from datetime import date, datetime, timedelta, timezone

import psycopg
import pytest
from psycopg.conninfo import conninfo_to_dict, make_conninfo
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from app import content, db, history
from helpers import (NOTES, Who, accepted, account_id, add_measure, add_risk, add_run, add_test, approve,
                     broken, call, complete_draft, events, forge, give_role, impossible, new_system, read, reopen,
                     run_all_tests, send, sql, submit, system_of, verify)

NOON = datetime(2026, 3, 10, 12, 0, tzinfo=timezone.utc)
WORKED = "Version 1 was approved by someone who worked on it."
NOT_THE_ACTOR = "The approved_by of version 1 differs from its approval event."
NOT_JUDGED = "Version 1 was approved without its overall residual risk judged acceptable."
NO_DATE = "Version 1 was approved without a later review date."
NOT_ACCEPTED = "Version 1 was approved without accepting everything set aside."


def in_review():
    draft = complete_draft()
    submit(draft.version)
    return draft


def with_set_aside():
    """A version in review with two set-aside items, and the acceptances that name them."""
    draft = complete_draft()
    measure = add_measure(draft.risk)
    call("POST", f"/measures/{measure}/withdraw", "alice", {"reason": "r"})
    outside = add_risk(draft.version, hazard="outside")
    call("POST", f"/risks/{outside}/outside-scope", "alice", {"reason": "r"})
    submit(draft.version)
    return draft, accepted(("withdrawn_measure", measure), ("outside_scope_risk", outside))


def approve_by_sql(database, version_id, actor="bob", left_out=None, event_data=None, give=True, **changes):
    """`actor` and an `approved_by` in `changes` are names; the rows and the event get account ids.

    The actor is first given the approver role through the service, where the service allows it,
    unless `give` is False.
    """
    approver = Who(account_id(actor), actor)
    if give:
        give_role(system_of(version_id), actor, "approver")
    if changes.get("approved_by"):
        changes["approved_by"] = account_id(changes["approved_by"])
    with psycopg.connect(database, row_factory=dict_row) as connection:
        cursor = connection.cursor()
        version = cursor.execute("SELECT * FROM versions WHERE id = %s", [version_id]).fetchone()
        current = content.read(cursor, version)
        fields = {
            "overall_residual_judgement": "Acceptable.",
            "overall_residual_acceptable": True,
            "next_review_date": date.today() + timedelta(days=30),
            "approved_by": approver.id,
            "approved_at": datetime.now(timezone.utc),
            "approved_fingerprint": content.fingerprint(version, current),
            "accepted_set_aside": [{"kind": item["kind"], "id": item["id"], "reason": "r"}
                                   for item in content.set_aside(cursor, version, current)],
            **changes,
        }
        fields["accepted_set_aside"] = Jsonb(fields["accepted_set_aside"])
        row = db.update(cursor, "versions", version_id, state="approved", **fields)
        data = {name: row[name] for name in history.APPROVAL_FIELDS if name != left_out}
        history.record(cursor, version, approver, "version_approved",
                       data if event_data is None else event_data)
        return cursor.execute("SELECT max(id) AS id FROM events").fetchone()["id"]


def raw_event(database, version_id, action, written):
    """Append an event whose data is this text, which the service itself could not write."""
    with psycopg.connect(database) as connection:
        connection.execute(
            "INSERT INTO events (company_id, system_id, version_id, actor, actor_name, action, data, at, "
            "previous_hash, hash) "
            "SELECT company_id, system_id, version_id, actor, actor_name, %s, %s::json, now(), hash, 'x' "
            "FROM events "
            "WHERE version_id = %s ORDER BY id DESC LIMIT 1", [action, written, version_id])
        return connection.execute("SELECT max(id) FROM events").fetchone()[0]


# --- Check 1: one forged approval per rule -----------------------------------------------

@pytest.mark.parametrize("setup", [in_review, lambda: with_set_aside()[0]], ids=["plain", "set-aside"])
def test_a_forged_approval_that_follows_every_rule_passes(database, setup):
    """The control for the tests below, and a limit the README states. Red if a rule rejects it."""
    draft = setup()
    approve_by_sql(database, draft.version)

    assert verify(draft.system)["ok"] is True, verify(draft.system)


@pytest.mark.parametrize("changes, problem", [
    ({"actor": "alice"}, WORKED),
    ({"overall_residual_acceptable": False}, NOT_JUDGED),
    ({"overall_residual_judgement": "   "}, NOT_JUDGED),
    ({"approved_at": NOON, "next_review_date": NOON.date()}, NO_DATE),
    ({"approved_by": None}, NOT_THE_ACTOR),
    ({"actor": "alice", "approved_by": "bob"}, NOT_THE_ACTOR),
], ids=["author", "not-acceptable", "empty-judgement", "review-same-day",
        "no-approver", "author-behind-another-approver"])
def test_a_forged_approval_that_breaks_a_rule_is_reported(database, changes, problem):
    """Red if verify skips that rule, or trusts approved_by."""
    draft = in_review()
    approve_by_sql(database, draft.version, **changes)

    assert verify(draft.system) == broken(problem)


def test_a_forged_approval_over_a_gap_is_reported(database):
    """Red if verify does not recompute the gaps."""
    draft = in_review()
    sql(database, "UPDATE risks SET severity = NULL WHERE id = %s", draft.risk)
    approve_by_sql(database, draft.version)

    assert verify(draft.system) == broken("Version 1 was approved with gaps.")


@pytest.mark.parametrize("acceptances", [
    lambda items: items[:1],
    lambda items: items + accepted(("withdrawn_risk", 10**6)),
    lambda items: items + items[:1],
    lambda items: [{**items[0], "reason": "  "}, items[1]],
], ids=["one-missing", "one-extra", "one-twice", "empty-reason"])
def test_a_forged_approval_that_does_not_accept_exactly_the_list_is_reported(database, acceptances):
    """Red if verify does not hold the acceptances to the version's set-aside items."""
    draft, items = with_set_aside()
    approve_by_sql(database, draft.version, accepted_set_aside=acceptances(items))

    assert verify(draft.system) == broken(NOT_ACCEPTED)


def test_the_opener_cannot_be_hidden_by_rewriting_who_opened_the_version(database):
    """Red if the opener is read from the opened_by column and not from the history.

    Olga opens version 2: the helpers' admin records every system, so nobody else opens a version 1.
    """
    first = in_review()
    approve(first.version)
    version = reopen(first.system, actor="olga")["id"]
    run_all_tests(version)
    submit(version)
    sql(database, "UPDATE versions SET state = 'superseded' WHERE id = %s", first.version)
    forge(database, first.version, "version_superseded", {"superseded_by": 2}, actor="bob")
    sql(database, "UPDATE versions SET opened_by = %s WHERE id = %s", account_id("nobody"), version)
    approve_by_sql(database, version, actor="olga")

    assert verify(first.system) == broken("Version 2 was approved by someone who worked on it.")


def test_a_superseded_version_is_held_to_the_rules_too(database):
    """Red if only the approved version is checked."""
    first = in_review()
    approve_by_sql(database, first.version, actor="alice")
    second = reopen(first.system)["id"]
    run_all_tests(second)
    submit(second)
    sql(database, "UPDATE versions SET state = 'superseded' WHERE id = %s", first.version)
    forge(database, first.version, "version_superseded", {"superseded_by": 2}, actor="bob")
    approve_by_sql(database, second)

    assert verify(first.system) == broken(WORKED)


# --- Check 2: an honest approval late in the day -----------------------------------------

def test_an_approval_late_in_the_utc_day_passes_over_a_connection_ahead_of_utc(database, monkeypatch):
    """Red if the day of the approval is read in the connection's time zone."""
    draft = in_review()
    options = conninfo_to_dict(database)["options"] + " -c timezone=Etc/GMT-3"  # three hours ahead
    monkeypatch.setenv("DATABASE_URL", make_conninfo(os.environ["DATABASE_URL"], options=options))
    monkeypatch.setattr(db, "now", lambda: NOON.replace(hour=23, minute=30))

    approve(draft.version, next_review_date="2026-03-11")

    assert verify(draft.system)["ok"] is True, verify(draft.system)


# --- Check 3: odd values are faults, never crashes ---------------------------------------

def version_without_events(database, system_id, number):
    mallory = account_id("mallory")
    with psycopg.connect(database) as connection:
        return connection.execute(
            "INSERT INTO versions (company_id, system_id, number, reason, intended_purpose, opened_by) "
            "SELECT company_id, id, %s, 'incident', 'x', %s FROM systems WHERE id = %s RETURNING id",
            [number, mallory, system_id]).fetchone()[0]


@pytest.mark.parametrize("data", [{}, "x"], ids=["no-number", "not-an-object"])
@pytest.mark.parametrize("action", ["system_created", "version_opened"])
def test_an_opening_event_without_its_data_is_reported(database, action, data):
    """Red if the replay does not ask an opening event for its number."""
    mallory = account_id("mallory")
    with psycopg.connect(database) as connection:
        system = connection.execute("INSERT INTO systems (company_id, name) "
                                    "SELECT company_id, 'x' FROM accounts WHERE id = %s RETURNING id",
                                    [mallory]).fetchone()[0]
    version = version_without_events(database, system, 1)
    event = forge(database, version, action, data)

    assert verify(system) == impossible(event)


@pytest.mark.parametrize("data", [{}, []], ids=["no-reason", "not-an-object"])
def test_a_send_back_without_its_data_is_reported(database, data):
    """Red if the replay does not ask a send-back for its reason."""
    draft = in_review()
    sql(database, "UPDATE versions SET state = 'draft' WHERE id = %s", draft.version)
    event = forge(database, draft.version, "changes_requested", data)

    assert verify(draft.system) == impossible(event)


@pytest.mark.parametrize("field", history.APPROVAL_FIELDS)
def test_an_approval_event_lacking_a_field_is_reported(database, field):
    """Red if the replay does not ask an approval event for every approval field."""
    draft = in_review()
    event = approve_by_sql(database, draft.version, left_out=field)

    assert verify(draft.system) == impossible(event)


def test_an_approval_event_that_is_not_an_object_is_reported(database):
    """Red if the replay takes any data for an approval."""
    draft = in_review()
    event = approve_by_sql(database, draft.version, event_data=[1])

    assert verify(draft.system) == impossible(event)


def test_a_content_event_that_is_not_an_object_is_reported(database):
    """Red if only the events with required keys are asked for an object."""
    draft = complete_draft()
    event = forge(database, draft.version, "risk_changed", "x")

    assert verify(draft.system) == impossible(event)


@pytest.mark.parametrize("changes, problem", [
    ({"next_review_date": None}, NO_DATE),
    ({"approved_at": None}, NO_DATE),
    ({"overall_residual_judgement": None}, NOT_JUDGED),
    ({"accepted_set_aside": "x"}, NOT_ACCEPTED),
    ({"accepted_set_aside": [1]}, NOT_ACCEPTED),
    ({"accepted_set_aside": [{"kind": "withdrawn_risk", "id": 1}]}, NOT_ACCEPTED),
], ids=["no-review-date", "no-approval-time", "no-judgement", "acceptances-are-text",
        "acceptances-are-numbers", "acceptance-without-reason"])
def test_an_odd_stored_approval_value_fails_its_rule(database, changes, problem):
    """Red if the rule that reads the value cannot take it."""
    draft = in_review()
    approve_by_sql(database, draft.version, **changes)

    assert verify(draft.system) == broken(problem)


@pytest.mark.parametrize("written", ["[]", '{"intended_purpose": "5"}'], ids=["not-an-object", "not-an-id"])
def test_an_altered_record_of_who_wrote_the_text_rules_nobody_out(database, written):
    """Red if the approver rule crashes on it or lets it hide an author."""
    draft = in_review()
    sql(database, "UPDATE versions SET text_changed_by = %s WHERE id = %s", written, draft.version)
    approve_by_sql(database, draft.version)

    assert verify(draft.system) == broken(WORKED)


@pytest.mark.parametrize("written", [
    '{"x": 1e400}', '{"x": ' + "9" * 5000 + "}", '{"x": ' + "[" * 2000 + "]" * 2000 + "}",
], ids=["number-too-large-for-a-float", "number-too-long-to-read", "nested-too-deeply"])
def test_event_data_that_cannot_be_written_canonically_does_not_match_its_hash(database, written):
    """Red if the check lets the error of reading or writing the data escape."""
    draft = complete_draft()
    event = raw_event(database, draft.version, "risk_changed", written)

    assert verify(draft.system) == broken(f"Event {event} does not match its hash.")


@pytest.mark.parametrize("written", [
    "{}", "[]", '{"reason": ' + "9" * 5000 + "}",
], ids=["no-reason", "not-an-object", "unreadable"])
def test_a_draft_with_an_odd_send_back_event_can_still_be_read(database, written):
    """Red if the version read needs the send-back event to be well formed."""
    draft = in_review()
    sql(database, "UPDATE versions SET state = 'draft' WHERE id = %s", draft.version)
    raw_event(database, draft.version, "changes_requested", written)

    response = send("GET", f"/versions/{draft.version}", "reader")

    assert response.status_code == 200, response.text
    assert response.json()["changes_requested"]["reason"] is None
