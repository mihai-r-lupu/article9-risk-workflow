"""Corrections checks 6, 7 and 8: what is set aside or reused, and the approver accepting it."""

import psycopg
import pytest

from helpers import (TEST, accepted, add_measure, add_risk, add_run, add_test, approval, approve,
                     approved_system, call, complete_draft, events, forge_approver, read, record, refused, reopen,
                     run_all_tests, set_aside, submit, verify)


def withdraw(kind, record_id, reason="entered in error"):
    call("POST", f"/{kind}s/{record_id}/withdraw", "alice", {"reason": reason})


def mark_outside(risk, reason="nothing in the design can reduce it"):
    call("POST", f"/risks/{risk}/outside-scope", "alice", {"reason": reason})


def measured_test(draft, metric, value=0.9, evidence=None, risk=None):
    """A test with one run, and the ids of both."""
    test = add_test(risk or draft.risk, metric=metric)
    return test, add_run(test, value=value, evidence=evidence)["id"]


def a_bit_of_everything():
    """Version 2 of a system, holding every kind of set-aside item beside records that are none."""
    draft = complete_draft(test=False)
    measured_test(draft, "changed later", evidence="report one")
    measured_test(draft, "left alone")
    measured_test(draft, "changed, then withdrawn")
    submit(draft.version)
    approve(draft.version)
    version = reopen(draft.system)["id"]
    changed, untouched, dropped = [test["id"] for test in read(version)["content"]["risks"][0]["tests"]]
    risk = read(version)["content"]["risks"][0]["id"]
    ids = {"version": version, "risk": risk, "changed": changed, "dropped": dropped}

    call("PATCH", f"/tests/{changed}", "alice", {"threshold": 0.1})
    ids["repeated run"] = add_run(changed, value=0.9, evidence="report one")["id"]
    add_run(untouched)  # a passing result seen for the first time
    call("PATCH", f"/tests/{dropped}", "alice", {"comparator": "<="})
    withdraw("test", dropped, "wrong direction")

    ids["measure"] = add_measure(risk, description="Blind the names")
    withdraw("measure", ids["measure"], "not feasible")

    ids["test"], ids["run on withdrawn test"] = measured_test(draft, "gone test", 0.1, "e1", risk)
    add_run(ids["test"])  # it passed: not a failed run, although it no longer counts
    withdraw("test", ids["test"], "bad test")

    ids["withdrawn risk"] = add_risk(version, hazard="Gone hazard")
    add_measure(ids["withdrawn risk"])  # not itself withdrawn
    ids["test of it"], ids["run on withdrawn risk"] = measured_test(draft, "m", 0.1, "e2", ids["withdrawn risk"])
    withdraw("test", ids["test of it"])  # the risk's withdrawal is the first reason that applies
    mark_outside(ids["withdrawn risk"])  # and a withdrawn risk is listed as withdrawn only
    withdraw("risk", ids["withdrawn risk"], "duplicate")

    ids["outside risk"] = add_risk(version, hazard="Outside hazard")
    _, ids["run outside"] = measured_test(draft, "m", 0.1, "e3", ids["outside risk"])
    mark_outside(ids["outside risk"])

    ids["later"], ids["replaced run"] = measured_test(draft, "retried", 0.1, "e4", risk)
    add_run(ids["later"])  # passing, then replaced itself
    add_run(ids["later"])

    ids["failing"], _ = measured_test(draft, "still failing", 0.1, "e5", risk)  # decides: a gap, not set aside
    return ids


# --- Check 6 -----------------------------------------------------------------------------

def test_every_kind_of_set_aside_item_is_listed_and_nothing_else():
    """Red if one kind is skipped, or a live, passing, deciding or unchanged record is listed."""
    ids = a_bit_of_everything()

    assert sorted(set_aside(ids["version"])) == sorted([
        ("changed_pass_mark", ids["changed"]),
        ("repeated_run", ids["repeated run"]),
        ("withdrawn_test", ids["dropped"]),
        ("withdrawn_measure", ids["measure"]),
        ("withdrawn_test", ids["test"]),
        ("failed_run", ids["run on withdrawn test"]),
        ("withdrawn_risk", ids["withdrawn risk"]),
        ("withdrawn_test", ids["test of it"]),
        ("failed_run", ids["run on withdrawn risk"]),
        ("outside_scope_risk", ids["outside risk"]),
        ("failed_run", ids["run outside"]),
        ("failed_run", ids["replaced run"]),
    ])


def test_a_failed_run_says_why_it_no_longer_counts():
    """Red if one of the four reasons is dropped or taken in another order."""
    ids = a_bit_of_everything()

    why = {item["id"]: item["why"] for item in read(ids["version"])["set_aside"] if item["kind"] == "failed_run"}

    assert why == {
        ids["run on withdrawn risk"]: "The risk was withdrawn.",
        ids["run on withdrawn test"]: "The test was withdrawn.",
        ids["run outside"]: "The risk was marked outside Article 9 scope.",
        ids["replaced run"]: "A later run replaced it.",
    }


def test_each_item_says_what_it_is():
    """Red if an item loses its description, pass marks, run facts, reason or explanation."""
    ids = a_bit_of_everything()
    items = {(item["kind"], item["id"]): item for item in read(ids["version"])["set_aside"]}
    old = {**TEST, "metric": "changed later"}
    run_at = record(ids["version"], "test", ids["changed"])["runs"][0]["run_at"]

    assert items["changed_pass_mark", ids["changed"]] == {
        "kind": "changed_pass_mark", "id": ids["changed"], "metric": "changed later",
        "pass_mark": {**old, "threshold": 0.1}, "previous_pass_mark": old,
        "why": "The pass mark differs from version 1's.",
    }
    assert items["repeated_run", ids["repeated run"]] == {
        "kind": "repeated_run", "id": ids["repeated run"], "metric": "changed later",
        "pass_mark": {**old, "threshold": 0.1}, "value": 0.9, "run_at": run_at, "evidence": "report one",
        "why": "Same value and evidence as a result in version 1.",
    }
    dropped = {**TEST, "metric": "changed, then withdrawn"}
    added = [{"id": ids[name], "metric": metric, "pass_mark": {**TEST, "metric": metric}}
             for name, metric in (("later", "retried"), ("failing", "still failing"))]
    assert items["withdrawn_test", ids["dropped"]] == {
        "kind": "withdrawn_test", "id": ids["dropped"], "metric": "changed, then withdrawn",
        "pass_mark": {**dropped, "comparator": "<="}, "previous_pass_mark": dropped,
        "new_tests_of_the_risk": added, "reason": "wrong direction",
    }
    assert items["withdrawn_test", ids["test"]] == {
        "kind": "withdrawn_test", "id": ids["test"], "metric": "gone test",
        "pass_mark": {**TEST, "metric": "gone test"}, "new_tests_of_the_risk": added, "reason": "bad test"}
    assert items["withdrawn_measure", ids["measure"]] == {
        "kind": "withdrawn_measure", "id": ids["measure"], "description": "Blind the names",
        "reason": "not feasible"}
    assert items["withdrawn_risk", ids["withdrawn risk"]] == {
        "kind": "withdrawn_risk", "id": ids["withdrawn risk"], "hazard": "Gone hazard", "reason": "duplicate"}
    assert items["outside_scope_risk", ids["outside risk"]] == {
        "kind": "outside_scope_risk", "id": ids["outside risk"], "hazard": "Outside hazard",
        "reason": "nothing in the design can reduce it"}
    replaced = items["failed_run", ids["replaced run"]]
    assert (replaced["metric"], replaced["value"], replaced["evidence"]) == ("retried", 0.1, "e4")
    assert replaced["pass_mark"] == {**TEST, "metric": "retried"} and replaced["run_at"]


def test_nothing_is_set_aside_in_a_plain_assessment():
    """Red if live, passing or newly measured records are listed."""
    draft = approved_system()
    version = reopen(draft.system)["id"]
    run_all_tests(version)

    assert (set_aside(draft.version), set_aside(version)) == ([], [])


# --- Round 2, check 4: what replaced a withdrawn test ------------------------------------

def test_a_withdrawn_test_shows_its_pass_mark_and_the_tests_added_to_its_risk():
    """Red if a field is dropped, or the list holds a copied, a withdrawn or another risk's test."""
    draft = complete_draft(test=False)
    measured_test(draft, "ratio")
    measured_test(draft, "copied and kept")
    submit(draft.version)
    approve(draft.version)
    version = reopen(draft.system)["id"]
    risk = read(version)["content"]["risks"][0]
    strict = risk["tests"][0]["id"]
    add_run(strict, value=0.75)  # it fails "at least 0.8"
    withdraw("test", strict, "too strict")
    looser = add_test(risk["id"], metric="ratio", threshold=0.7)
    add_run(looser, value=0.75)
    mistake = add_test(risk["id"], metric="typed by mistake")
    withdraw("test", mistake)
    other = add_risk(version, hazard="another risk")
    add_test(other, metric="of another risk")
    alone = add_risk(version, hazard="a risk with one test")
    only = add_test(alone)
    withdraw("test", only)

    items = {item["id"]: item for item in read(version)["set_aside"] if item["kind"] == "withdrawn_test"}

    mark = {**TEST, "metric": "ratio"}
    replacement = [{"id": looser, "metric": "ratio", "pass_mark": {**mark, "threshold": 0.7}}]
    assert items[strict]["pass_mark"] == mark
    assert items[strict]["new_tests_of_the_risk"] == replacement
    assert items[mistake]["new_tests_of_the_risk"] == replacement
    assert items[only]["new_tests_of_the_risk"] == []


# --- Check 7: repeated results -----------------------------------------------------------

def first_version_with_report(evidence="Report ABC"):
    draft = complete_draft(test=False)
    measured_test(draft, "ratio", evidence=evidence)
    submit(draft.version)
    approve(draft.version)
    return draft


def test_a_result_typed_again_into_a_new_test_is_noticed_whatever_its_case():
    """Red if only the copied test is compared, or the evidence reference is compared exactly."""
    draft = first_version_with_report()
    version = reopen(draft.system)["id"]
    risk = read(version)["content"]["risks"][0]["id"]
    withdraw("test", read(version)["content"]["risks"][0]["tests"][0]["id"])
    fresh = add_test(risk)

    again = add_run(fresh, value=0.9, evidence="report abc")["id"]
    add_run(fresh, value=0.91, evidence="report abc")  # another number
    add_run(fresh, value=0.9, evidence="Report ABD")  # another report

    assert [item for item in set_aside(version) if item[0] == "repeated_run"] == [("repeated_run", again)]


def test_a_repeated_result_names_the_latest_earlier_version_that_has_it():
    """Red if the first earlier version is named."""
    draft = first_version_with_report()
    second = reopen(draft.system)["id"]
    run = add_run(read(second)["content"]["risks"][0]["tests"][0]["id"], evidence="Report ABC")["id"]
    submit(second)
    approve(second, "carol", accepted_set_aside=accepted(("repeated_run", run)))
    third = reopen(draft.system)["id"]
    add_run(read(third)["content"]["risks"][0]["tests"][0]["id"], evidence="Report ABC")

    assert [item["why"] for item in read(third)["set_aside"]] == [
        "Same value and evidence as a result in version 2."]


# --- Check 8: accepting ------------------------------------------------------------------

NOT_LISTED = "accepted_set_aside: each set-aside item of this version once, and nothing else."
NOT_ACCEPTED = "Approval needs every set-aside item accepted, each with a reason."


def waiting_for_approval():
    """A version in review with two set-aside items."""
    draft = complete_draft()
    measure = add_measure(draft.risk)
    withdraw("measure", measure)
    outside = add_risk(draft.version, hazard="outside")
    mark_outside(outside)
    submit(draft.version)
    return draft, ("withdrawn_measure", measure), ("outside_scope_risk", outside)


def refuse(draft, status, code, items, actor="bob"):
    body = approval(draft.version)
    if items is not None:
        body["accepted_set_aside"] = items
    answer = refused(status, code, "POST", f"/versions/{draft.version}/approve", actor, body)
    assert read(draft.version)["state"] == "in_review"
    return answer


def test_approval_with_an_item_missing_is_refused_and_names_it():
    """Red if the missing items are not looked for."""
    draft, measure, outside = waiting_for_approval()

    one = refuse(draft, 409, "set_aside_not_accepted", accepted(measure))
    none = refuse(draft, 409, "set_aside_not_accepted", None)

    assert (one["message"], one["missing"]) == (NOT_ACCEPTED, [{"kind": outside[0], "id": outside[1]}])
    assert none["missing"] == [{"kind": kind, "id": record_id} for kind, record_id in (measure, outside)]


def test_an_acceptance_without_a_reason_is_refused():
    """Red if the reason becomes optional."""
    draft, measure, outside = waiting_for_approval()
    items = accepted(measure) + accepted(outside, reason="   ")

    refuse(draft, 422, "invalid_input", items)


@pytest.mark.parametrize("extra", [("withdrawn_risk", 10**6), ("no_such_kind", 1)], ids=["item", "kind"])
def test_accepting_something_that_is_not_on_the_list_is_refused(extra):
    """Red if names outside the list are let through."""
    draft, measure, outside = waiting_for_approval()

    answer = refuse(draft, 422, "invalid_input", accepted(measure, outside, extra))

    assert answer["message"] == NOT_LISTED


def test_accepting_an_item_twice_is_refused():
    """Red if doubles are let through."""
    draft, measure, outside = waiting_for_approval()

    answer = refuse(draft, 422, "invalid_input", accepted(measure, outside, measure))

    assert answer["message"] == NOT_LISTED


def test_the_acceptance_checks_come_after_the_others_and_unknown_items_first(database):
    """Red if the list is checked before the older rules, or missing before unknown."""
    draft, measure, _ = waiting_for_approval()
    unknown = ("withdrawn_risk", 10**6)
    forge_approver(database, draft.version, "alice")  # so the "worked on it" rule is what refuses her

    refuse(draft, 403, "approver_conflict", accepted(unknown), actor="alice")
    refuse(draft, 422, "invalid_input", accepted(measure, unknown))  # one is missing, one unknown
    body = approval(draft.version, next_review_date="2000-01-01", accepted_set_aside=accepted(unknown))
    late = refused(422, "invalid_input", "POST", f"/versions/{draft.version}/approve", "bob", body)
    assert late["message"] == "next_review_date: must be after today."


def test_exactly_the_list_is_accepted_and_kept(database):
    """Red if the acceptances are not stored, left out of the event, or not compared by verify."""
    draft, measure, outside = waiting_for_approval()
    items = accepted(outside, measure, reason="Checked with the data team.")  # any order will do

    approve(draft.version, accepted_set_aside=items)

    approval_seen = read(draft.version)["approval"]
    assert approval_seen["accepted_set_aside"] == items
    assert events(draft.system)[-1]["data"] == approval_seen
    assert verify(draft.system)["ok"] is True

    with psycopg.connect(database) as connection:
        connection.execute("UPDATE versions SET accepted_set_aside = '[]' WHERE id = %s", [draft.version])

    assert verify(draft.system) == {
        "ok": False, "problem": "The accepted_set_aside of version 1 differs from its approval event."}


def test_with_nothing_set_aside_the_field_may_be_left_out():
    """Red if approval insists on the field, or records nothing for it."""
    draft = approved_system()

    assert read(draft.version)["approval"]["accepted_set_aside"] == []
