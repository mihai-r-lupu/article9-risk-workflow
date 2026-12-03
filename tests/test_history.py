"""Acceptance checks 8 and 10: the history, and what the database itself refuses."""

import psycopg
import pytest

from helpers import (account_id, add_measure, add_test, approved_system, call, complete_draft, events,
                     new_system, send_back, submit, two_approved_versions, verify)


# --- Check 8 -----------------------------------------------------------------------------

def test_two_approved_versions_verify_with_every_event_counted():
    """Red if a write stops recording its event, or records two."""
    first, _ = two_approved_versions()

    # Version 1: created, alice made its writer, notes, risk, measure, test, run, submitted, bob made
    # an approver, approved = 10. Version 2: opened, run, submitted, carol made an approver,
    # previous superseded, approved = 6. The three role events belong to the system, not a version.
    assert verify(first.system) == {"ok": True, "events": 16}


def test_every_other_kind_of_change_writes_one_event_with_its_values():
    """Red if change() stops recording, if an unchanged write records, or the send-back reason is lost."""
    draft = complete_draft()
    measure = add_measure(draft.risk)
    test = add_test(draft.risk)
    seen = len(events(draft.system))
    call("PATCH", f"/risks/{draft.risk}", "ana", {"severity": 5})
    call("PATCH", f"/risks/{draft.risk}", "ana", {"severity": 5})  # changes nothing
    call("POST", f"/risks/{draft.risk}/outside-scope", "ana", {"reason": "r"})
    call("POST", f"/risks/{draft.risk}/in-scope", "ana")
    call("PATCH", f"/measures/{measure}", "ana", {"status": "planned"})
    call("POST", f"/measures/{measure}/withdraw", "ana", {"reason": "r"})
    call("PATCH", f"/tests/{test}", "ana", {"threshold": 0.9})
    call("POST", f"/tests/{test}/withdraw", "ana", {"reason": "r"})
    call("PATCH", f"/versions/{draft.version}", "ana", {"misuse_note": "new"})
    submit(draft.version)
    send_back(draft.version, "bob")
    call("POST", f"/risks/{draft.risk}/withdraw", "ana", {"reason": "r"})

    written = events(draft.system)[seen:]

    assert [(e["action"], e["actor_name"]) for e in written] == [
        ("role_given", "keeper"),  # ana made a writer before her first write
        ("risk_changed", "ana"), ("risk_marked_outside_scope", "ana"), ("risk_back_in_scope", "ana"),
        ("measure_changed", "ana"), ("measure_withdrawn", "ana"), ("test_changed", "ana"),
        ("test_withdrawn", "ana"), ("version_changed", "ana"), ("version_submitted", "alice"),
        ("role_given", "keeper"),  # bob made an approver before he sends it back
        ("changes_requested", "bob"), ("risk_withdrawn", "ana"),
    ]
    assert written[1]["data"]["severity"] == 5
    assert written[6]["data"]["threshold"] == 0.9
    assert written[11]["data"] == {"reason": "Explain the rationale."}
    assert verify(draft.system)["ok"] is True


def test_the_approval_event_holds_every_approval_field():
    """Red if the approval event drops a field."""
    draft = approved_system()
    approval = call("GET", f"/versions/{draft.version}", "reader")["approval"]

    event = events(draft.system)[-1]

    assert (event["action"], event["data"]) == ("version_approved", approval)
    assert set(approval) == {"overall_residual_judgement", "overall_residual_acceptable",
                             "next_review_date", "approved_by", "approved_at", "approved_fingerprint",
                             "accepted_set_aside"}


@pytest.mark.parametrize("statement", [
    "UPDATE events SET actor_name = 'mallory'", "DELETE FROM events", "TRUNCATE events",
], ids=["update", "delete", "truncate"])
def test_the_database_refuses_to_change_or_remove_events(database, statement):
    """Red if the matching trigger is dropped from schema.sql."""
    draft = approved_system()

    with psycopg.connect(database) as connection:
        with pytest.raises(psycopg.errors.RaiseException, match="history events cannot be changed"):
            connection.execute(statement)

    assert verify(draft.system) == {"ok": True, "events": 10}  # 8, and alice and bob given their roles


NTH_EVENT = "id = (SELECT id FROM events ORDER BY id OFFSET {} LIMIT 1)"


@pytest.mark.parametrize("tampering, problem", [
    ("UPDATE events SET actor_name = 'mallory' WHERE " + NTH_EVENT.format(2), "does not match its hash"),
    ("DELETE FROM events WHERE " + NTH_EVENT.format(3), "does not follow"),
    ("DELETE FROM events WHERE " + NTH_EVENT.format(0), "does not follow"),
    ("UPDATE risks SET severity = 1 WHERE version_id = "
     "(SELECT id FROM versions WHERE state = 'approved')", "content of version 2 differs"),
    ("UPDATE risks SET severity = 1 WHERE version_id = "
     "(SELECT id FROM versions WHERE state = 'superseded')", "content of version 1 differs"),
    ("UPDATE versions SET approved_by = opened_by WHERE state = 'approved'",
     "approved_by of version 2 differs"),
], ids=["edited-event", "removed-middle", "removed-first", "edited-approved-risk",
        "edited-superseded-risk", "edited-approver"])
def test_verify_reports_tampering_done_with_the_guard_off(database, tampering, problem):
    """Red if verify drops the check that matches this tampering."""
    first, _ = two_approved_versions()
    with psycopg.connect(database) as connection:
        connection.execute("ALTER TABLE events DISABLE TRIGGER USER")
        assert connection.execute(tampering).rowcount == 1, "the tampering must change exactly one row"

    answer = verify(first.system)

    assert answer["ok"] is False and problem in answer["problem"], answer


# --- Check 10 ----------------------------------------------------------------------------

@pytest.mark.parametrize("existing, second, index", [
    ("approved", "approved", "one_approved_version"),
    ("draft", "draft", "one_open_version"),
    ("draft", "in_review", "one_open_version"),
])
def test_the_database_refuses_a_second_approved_or_open_version(database, existing, second, index):
    """Red if the index is dropped from schema.sql."""
    system = approved_system().system if existing == "approved" else new_system()[0]

    with psycopg.connect(database) as connection:
        with pytest.raises(psycopg.errors.UniqueViolation) as refusal:
            connection.execute(
                "INSERT INTO versions (company_id, system_id, number, state, reason, intended_purpose, opened_by) "
                "SELECT company_id, id, 2, %s, 'incident', 'x', %s FROM systems WHERE id = %s",
                [second, account_id("mallory"), system])

    assert refusal.value.diag.constraint_name == index
