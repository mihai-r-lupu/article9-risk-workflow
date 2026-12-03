"""Acceptance checks 2, 3 and 4, the other state moves, and the reviews-due list."""

from datetime import datetime, timedelta, timezone

import pytest

from app import db
from helpers import (account, account_id, add_run, add_test, approval, approve, approved_system, call,
                     complete_draft, forge_approver, named, read, refused, reopen, run_all_tests, send_back, submit,
                     token_of, two_approved_versions)

CONFLICT = "You worked on this version, so someone else has to approve it."


def refuse_approver(database, version, actor):
    """The worker is made the version's approver by a forged role event, so that the "worked on it"
    rule, the second guard, is what refuses them. Its control approves on a system of its own: the
    history check rightly reports the forged event."""
    forge_approver(database, version, actor)
    answer = refused(403, "approver_conflict", "POST", f"/versions/{version}/approve", actor,
                     approval(version))
    assert answer["message"] == CONFLICT
    assert read(version)["state"] == "in_review"


# --- Check 2 -----------------------------------------------------------------------------

def test_a_second_approval_supersedes_the_first():
    """Red if approve() stops superseding the previous approved version."""
    draft = complete_draft()
    submit(draft.version)
    seen = read(draft.version)["fingerprint"]
    approve(draft.version, "bob")

    first = read(draft.version)
    assert first["state"] == "approved"
    assert (first["approval"]["approved_by"], first["approval"]["approved_fingerprint"]) == (
        account_id("bob"), seen)
    assert datetime.fromisoformat(first["approval"]["approved_at"]) <= datetime.now(timezone.utc)

    second = reopen(draft.system)["id"]
    run_all_tests(second)
    submit(second)
    approve(second, "carol")

    assert (read(second)["state"], read(second)["approval"]["approved_by"]) == ("approved", account_id("carol"))
    superseded = read(draft.version)
    assert superseded["state"] == "superseded"
    assert superseded["approval"] == first["approval"]


# --- Check 3: who may not approve --------------------------------------------------------

def opened_by_olga():
    draft = approved_system()
    version = reopen(draft.system, actor="olga")["id"]
    run_all_tests(version, "alice")
    submit(version, "alice")
    return version


def test_the_one_who_only_opened_the_version_cannot_approve_it(database):
    """Red if the opening of the version stops counting as work on it."""
    refuse_approver(database, opened_by_olga(), "olga")
    approve(opened_by_olga(), "carol")


def submitted_by_sam():
    draft = complete_draft()
    submit(draft.version, "sam")
    send_back(draft.version, "bob")
    submit(draft.version, "alice")
    return draft.version


def test_one_who_ever_submitted_cannot_approve(database):
    """Red if worked_on() leaves out submitters, or counts sending back."""
    refuse_approver(database, submitted_by_sam(), "sam")
    approve(submitted_by_sam(), "bob")


def overwritten_chris():
    draft = complete_draft()
    call("PATCH", f"/risks/{draft.risk}", "chris", {"hazard": "A first wording"})
    call("PATCH", f"/risks/{draft.risk}", "alice", {"hazard": "The final wording"})
    submit(draft.version)
    return draft.version


def test_one_who_changed_content_cannot_approve_even_after_it_was_overwritten(database):
    """Red if worked_on() leaves out the actors of content events."""
    refuse_approver(database, overwritten_chris(), "chris")
    approve(overwritten_chris(), "carol")


def dana_writes_risk(draft):
    call("PATCH", f"/risks/{draft.risk}", "dana", {"hazard": "Dana's wording"})


def dana_writes_measure(draft):
    call("PATCH", f"/measures/{draft.measure}", "dana", {"description": "Dana's measure"})


def dana_writes_test(draft):
    add_run(add_test(draft.risk, "dana"), "alice")


def dana_writes_note(draft):
    call("PATCH", f"/versions/{draft.version}", "dana", {"misuse_note": "Dana's note"})


def dana_writes_purpose(draft):
    call("PATCH", f"/versions/{draft.version}", "dana", {"intended_purpose": "Dana's purpose"})


@pytest.mark.parametrize("write", [dana_writes_risk, dana_writes_measure, dana_writes_test,
                                   dana_writes_note, dana_writes_purpose],
                         ids=["risk", "measure", "test", "note", "purpose"])
def test_the_last_author_of_something_carried_over_cannot_approve(database, write):
    """Red if worked_on() leaves out that kind of last author, or copying loses it."""
    def carried_over():
        draft = complete_draft()
        write(draft)
        submit(draft.version)
        approve(draft.version, "bob")
        version = reopen(draft.system, actor="olga")["id"]
        run_all_tests(version, "olga")
        submit(version, "olga")
        return version

    refuse_approver(database, carried_over(), "dana")  # dana did nothing in this version
    approve(carried_over(), "carol")


def test_setting_the_purpose_at_creation_counts_in_later_versions(database):
    """Red if creating a system stops recording who wrote the purpose."""
    named("erin", "erin", admin=True)  # only an admin records a system
    created = call("POST", "/systems", "erin", {"name": "CV ranking", "intended_purpose": "Rank applications"})
    version = created["version"]["id"]
    notes = {"misuse_note": "m", "interaction_note": "i", "deployer_note": "d", "vulnerable_note": "v"}
    call("PATCH", f"/versions/{version}", "alice", notes)
    risk = call("POST", f"/versions/{version}/risks", "alice", {
        "hazard": "h", "affects": "health", "source": "intended_use", "severity": 1, "likelihood": 1,
        "residual_severity": 1, "residual_likelihood": 1, "residual_acceptable": True, "rationale": "r"})
    call("POST", f"/risks/{risk['id']}/measures", "alice",
         {"kind": "control", "description": "d", "status": "implemented"})
    add_run(add_test(risk["id"]))
    submit(version)
    approve(version, "bob")
    later = reopen(created["id"], actor="olga")["id"]
    run_all_tests(later, "olga")
    submit(later, "olga")

    refuse_approver(database, later, "erin")


# --- Check 4 -----------------------------------------------------------------------------

def test_a_fingerprint_read_before_a_change_is_refused():
    """Red if approve() stops comparing the fingerprint."""
    draft = complete_draft()
    submit(draft.version)
    read_before = approval(draft.version)
    send_back(draft.version)
    call("PATCH", f"/risks/{draft.risk}", "alice", {"severity": 5})
    submit(draft.version)

    answer = refused(409, "stale_fingerprint", "POST", f"/versions/{draft.version}/approve", "bob",
                     read_before)

    assert answer["message"] == "The content changed after you read it. Read it again before approving."
    assert read(draft.version)["state"] == "in_review"
    approve(draft.version, "bob")


MISSING = object()


@pytest.mark.parametrize("field, value, code", [
    ("overall_residual_acceptable", False, "residual_not_acceptable"),
    ("overall_residual_acceptable", MISSING, "invalid_input"),
    ("overall_residual_judgement", "   ", "invalid_input"),
    ("next_review_date", datetime.now(timezone.utc).date().isoformat(), "invalid_input"),
], ids=["not-acceptable", "flag-missing", "judgement-empty", "review-today"])
def test_approval_needs_a_positive_judgement_and_a_later_review_date(field, value, code):
    """Red if the matching check is removed: the flag, the model field, or the date comparison."""
    draft = complete_draft()
    submit(draft.version)
    body = approval(draft.version)
    body[field] = value
    if value is MISSING:
        del body[field]

    refused(422, code, "POST", f"/versions/{draft.version}/approve", "bob", body)

    assert read(draft.version)["state"] == "in_review"


# --- The other state moves ---------------------------------------------------------------

def in_state(state):
    draft = complete_draft()
    if state != "draft":
        submit(draft.version)
    if state == "approved":
        approve(draft.version)
    return draft


@pytest.mark.parametrize("state, move", [
    ("in_review", "submit"), ("approved", "submit"),
    ("draft", "request-changes"), ("approved", "request-changes"),
    ("draft", "approve"), ("approved", "approve"),
])
def test_every_other_state_move_is_refused(state, move):
    """Red if that move stops checking the state it starts from."""
    version = in_state(state).version
    body = {"submit": None, "request-changes": {"reason": "again"}, "approve": approval(version)}[move]
    actor = "alice" if move == "submit" else "bob"  # its writer submits, its approver decides

    refused(409, "wrong_state", "POST", f"/versions/{version}/{move}", actor, body)

    assert read(version)["state"] == state


@pytest.mark.parametrize("body", [{}, {"reason": "  "}], ids=["missing", "blank"])
def test_sending_back_needs_a_reason(body):
    """Red if the reason becomes optional."""
    version = in_state("in_review").version

    refused(422, "invalid_input", "POST", f"/versions/{version}/request-changes", "bob", body)

    assert read(version)["state"] == "in_review"


# --- Reviews due -------------------------------------------------------------------------

def test_a_review_is_due_from_its_date_for_the_approved_version_only(monkeypatch):
    """Red if the list drops the review day itself, or includes a superseded version."""
    first, second = two_approved_versions()  # both reviews are dated tomorrow
    assert call("GET", "/reviews/due", "reader") == []

    reader = account("reader")
    monkeypatch.setattr(db, "now", lambda: datetime.now(timezone.utc) + timedelta(days=1))
    reader["token"] = token_of(reader["email"])  # the one signed in before has run out by then
    due = call("GET", "/reviews/due", "reader")

    assert [(item["system_id"], item["version_id"], item["number"]) for item in due] == [
        (first.system, second, 2)
    ]
