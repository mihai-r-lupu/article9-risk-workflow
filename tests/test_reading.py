"""Corrections checks 9, 10 and 11: reading, what the fingerprint covers, and two systems."""

import psycopg
import pytest

from app.content import TEXT_FIELDS
from helpers import (WRITES, account_id, add_run, add_test, approve, approved_system, call, complete_draft,
                     events, new_system, read, reopen, run_all_tests, send_back, set_aside, submit, verify)


# --- Check 9 -----------------------------------------------------------------------------

def test_every_system_is_listed_with_its_versions_and_their_states():
    """Red if a system or a version is left out, mixed into another system, or out of order."""
    assert call("GET", "/systems", "reader") == []
    first = approved_system()
    other, other_version = new_system()
    second = reopen(first.system, reason="incident")["id"]

    assert call("GET", "/systems", "reader") == [
        {"id": first.system, "name": "CV ranking", "versions": [
            {"id": first.version, "number": 1, "state": "approved", "reason": "initial"},
            {"id": second, "number": 2, "state": "draft", "reason": "incident"},
        ]},
        {"id": other, "name": "CV ranking", "versions": [
            {"id": other_version, "number": 1, "state": "draft", "reason": "initial"}]},
    ]


def test_a_version_read_names_its_system():
    """Red if the name is not read from the system."""
    created = call("POST", "/systems", "admin", {"name": "Credit scoring", "intended_purpose": "p"})

    assert read(created["version"]["id"])["system_name"] == "Credit scoring"


def test_the_latest_send_back_shows_while_the_version_is_a_draft():
    """Red if it shows outside a draft, or an earlier send-back wins."""
    draft = complete_draft()
    assert read(draft.version)["changes_requested"] is None
    submit(draft.version)
    send_back(draft.version, "bob")
    first = read(draft.version)["changes_requested"]
    assert (first["by"], first["by_name"], first["reason"]) == (
        account_id("bob"), "bob", "Explain the rationale.")
    assert first["at"] == events(draft.system)[-1]["at"]

    submit(draft.version)
    assert read(draft.version)["changes_requested"] is None
    call("POST", f"/versions/{draft.version}/request-changes", "carol", {"reason": "Add a measure."})
    latest = read(draft.version)["changes_requested"]
    assert (latest["by"], latest["by_name"], latest["reason"]) == (
        account_id("carol"), "carol", "Add a measure.")

    submit(draft.version)
    approve(draft.version)
    assert read(draft.version)["changes_requested"] is None


def test_the_system_name_is_outside_the_fingerprint_and_the_history_check(database):
    """Red if the name is put into the fingerprint."""
    draft = approved_system()
    fingerprint = read(draft.version)["fingerprint"]

    with psycopg.connect(database) as connection:
        connection.execute("UPDATE systems SET name = 'Renamed'")

    assert (read(draft.version)["system_name"], read(draft.version)["fingerprint"]) == ("Renamed", fingerprint)
    assert verify(draft.system)["ok"] is True


# --- Check 10 ----------------------------------------------------------------------------

def purpose_or_note(name):
    return lambda draft: ("PATCH", f"/versions/{draft.version}", {name: "something new"})


CONTENT_WRITES = {
    **{name: write for name, write in WRITES.items() if name != "change-version"},
    **{name: purpose_or_note(name) for name in TEXT_FIELDS},
}


@pytest.mark.parametrize("write", CONTENT_WRITES)
def test_each_content_write_changes_the_fingerprint(write):
    """Red if the fingerprint leaves out what this write changes."""
    draft = complete_draft()
    if write == "in-scope":
        call("POST", f"/risks/{draft.risk}/outside-scope", "alice", {"reason": "9(3)"})
    if write == "change-test":
        draft.test = add_test(draft.risk)  # the first one has a result, so its pass mark is frozen
    before = read(draft.version)["fingerprint"]

    method, url, body = CONTENT_WRITES[write](draft)
    call(method, url, "alice", body)

    assert read(draft.version)["fingerprint"] != before


def test_two_new_systems_with_the_same_purpose_have_different_fingerprints():
    """Red if the system is left out of the fingerprint."""
    versions = [new_system()[1], new_system()[1]]

    assert read(versions[0])["content"] == read(versions[1])["content"]
    assert read(versions[0])["fingerprint"] != read(versions[1])["fingerprint"]


# --- Check 11 ----------------------------------------------------------------------------

def test_two_systems_keep_to_themselves():
    """Red if a query forgets which system it is about: supersede, chain, event list or check."""
    one, other = approved_system(), approved_system()
    one_next, other_next = reopen(one.system)["id"], reopen(other.system)["id"]
    run_all_tests(one_next)
    run_all_tests(other_next)
    submit(one_next)
    submit(other_next)

    approve(one_next, "carol")

    assert [read(version)["state"] for version in (one.version, one_next, other.version, other_next)] == [
        "superseded", "approved", "approved", "in_review"]
    approve(other_next, "carol")
    assert [read(version)["state"] for version in (one_next, other_next)] == ["approved", "approved"]
    for system, versions in ((one.system, {one.version, one_next}), (other.system, {other.version, other_next})):
        assert verify(system) == {"ok": True, "events": 16}  # 13, and alice, bob and carol given their roles
        assert {(event["system_id"], event["version_id"]) for event in events(system)} == {
            (system, version) for version in versions | {None}}  # a role event names no version


def system_with_report(evidence):
    """An approved version 1 whose only result cites this report."""
    draft = complete_draft(test=False)
    add_run(add_test(draft.risk), evidence=evidence)
    submit(draft.version)
    approve(draft.version)
    return draft


def test_a_result_of_another_system_is_never_repeated():
    """Red if earlier results are looked up across systems."""
    one = system_with_report("report of one")
    system_with_report("report of the other")
    version = reopen(one.system)["id"]
    test = read(version)["content"]["risks"][0]["tests"][0]["id"]

    add_run(test, evidence="report of the other")  # the same number, but new to this system
    own = add_run(test, evidence="report of one")["id"]  # the control: this one is repeated

    assert set_aside(version) == [("repeated_run", own)]
