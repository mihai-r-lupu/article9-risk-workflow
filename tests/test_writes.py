"""Acceptance checks 5, 6 and 7: writes outside a draft, pass marks and runs, and the two marks."""

import pytest

from helpers import (MEASURE, RISK, TEST, add_measure, add_risk, add_run, add_test, approve,
                     approved_system, call, client, complete_draft, gap_codes, gaps, now, read, record,
                     refused, reopen, shifted, submit)


def run_body(run_at=None, value=0.9):
    return {"value": value, "run_at": run_at or now(), "evidence": "evaluation report 7"}


# Every request that changes content, aimed at a complete draft.
WRITES = {
    "change-version": lambda d: ("PATCH", f"/versions/{d.version}", {"misuse_note": "changed"}),
    "add-risk": lambda d: ("POST", f"/versions/{d.version}/risks", RISK),
    "change-risk": lambda d: ("PATCH", f"/risks/{d.risk}", {"hazard": "changed"}),
    "withdraw-risk": lambda d: ("POST", f"/risks/{d.risk}/withdraw", {"reason": "error"}),
    "outside-scope": lambda d: ("POST", f"/risks/{d.risk}/outside-scope", {"reason": "9(3)"}),
    "in-scope": lambda d: ("POST", f"/risks/{d.risk}/in-scope", None),
    "add-measure": lambda d: ("POST", f"/risks/{d.risk}/measures", MEASURE),
    "change-measure": lambda d: ("PATCH", f"/measures/{d.measure}", {"description": "changed"}),
    "withdraw-measure": lambda d: ("POST", f"/measures/{d.measure}/withdraw", {"reason": "error"}),
    "add-test": lambda d: ("POST", f"/risks/{d.risk}/tests", TEST),
    "change-test": lambda d: ("PATCH", f"/tests/{d.test}", {"threshold": 0.1}),
    "withdraw-test": lambda d: ("POST", f"/tests/{d.test}/withdraw", {"reason": "error"}),
    "add-run": lambda d: ("POST", f"/tests/{d.test}/runs", run_body()),
}


# --- Check 5 -----------------------------------------------------------------------------

@pytest.mark.parametrize("write", WRITES)
def test_content_changes_only_in_a_draft(write):
    """Red if this request stops requiring a draft."""
    draft = complete_draft()
    submit(draft.version)
    method, url, body = WRITES[write](draft)
    before = read(draft.version)["fingerprint"]

    answer = refused(409, "not_draft", method, url, "alice", body)
    assert answer["message"] == "Only a draft can be changed."
    assert read(draft.version)["fingerprint"] == before

    approve(draft.version)
    refused(409, "not_draft", method, url, "alice", body)
    assert read(draft.version)["fingerprint"] == before


# --- Check 6: pass marks and runs --------------------------------------------------------

@pytest.mark.parametrize("change", [{"metric": "other"}, {"comparator": "<="}, {"threshold": 0.5}],
                         ids=["metric", "comparator", "threshold"])
def test_a_pass_mark_cannot_change_once_there_is_a_result(change):
    """Red if change_test stops looking for runs."""
    draft = complete_draft()
    before = record(draft.version, "test", draft.test)

    answer = refused(409, "pass_mark_frozen", "PATCH", f"/tests/{draft.test}", "alice", change)

    assert answer["message"] == ("This test already has a result, so its pass mark cannot change. "
                                 "Withdraw it with a reason and add a new test.")
    assert record(draft.version, "test", draft.test) == before


def new_test():
    """A complete draft plus one test that has no run yet."""
    draft = complete_draft()
    test = add_test(draft.risk)
    return draft, test, record(draft.version, "test", test)["pass_mark_set_at"]


def test_changing_a_pass_mark_restamps_it():
    """Red if change_test keeps the old pass-mark time."""
    draft, test, first_stamp = new_test()
    call("PATCH", f"/tests/{test}", "alice", {"threshold": 0.5})

    assert record(draft.version, "test", test)["pass_mark_set_at"] > first_stamp
    refused(422, "run_before_pass_mark", "POST", f"/tests/{test}/runs", "alice", run_body(first_stamp))


def test_a_run_dated_before_the_pass_mark_is_refused():
    """Red if record_run drops the comparison with the pass-mark time (no tolerance applies here)."""
    draft, test, stamp = new_test()

    refused(422, "run_before_pass_mark", "POST", f"/tests/{test}/runs", "alice",
            run_body(shifted(stamp, seconds=-1)))

    assert record(draft.version, "test", test)["runs"] == []


def test_a_run_dated_in_the_future_is_refused():
    """Red if record_run drops the future limit."""
    draft, test, _ = new_test()

    refused(422, "run_in_future", "POST", f"/tests/{test}/runs", "alice", run_body(shifted(now(), hours=1)))

    assert record(draft.version, "test", test)["runs"] == []


def test_a_client_clock_a_few_seconds_ahead_is_accepted():
    """Red if the clock tolerance is removed."""
    _, test, _ = new_test()

    add_run(test, run_at=shifted(now(), seconds=5))


@pytest.mark.parametrize("where", ["run-value", "threshold"])
@pytest.mark.parametrize("number", ["NaN", "Infinity", "-Infinity", "1e999"])
def test_numbers_that_are_not_finite_are_refused(where, number):
    """Red if models.Number starts allowing inf and nan."""
    draft, test, _ = new_test()
    if where == "run-value":
        url = f"/tests/{test}/runs"
        text = f'{{"value": {number}, "run_at": "{now()}", "evidence": "e"}}'
    else:
        url = f"/risks/{draft.risk}/tests"
        text = f'{{"metric": "m", "comparator": ">=", "threshold": {number}}}'
    before = read(draft.version)["fingerprint"]

    response = client.post(url, content=text, headers={"X-Actor": "alice", "Content-Type": "application/json"})

    assert (response.status_code, response.json()["code"]) == (422, "invalid_input"), response.text
    assert read(draft.version)["fingerprint"] == before


def test_the_run_with_the_latest_run_time_decides_and_every_run_stays():
    """Red if the deciding run is chosen by recording order instead of run time."""
    draft, test, stamp = new_test()
    add_run(test, value=0.5, run_at=now())  # fails
    add_run(test, value=0.9, run_at=shifted(stamp, microseconds=1))  # passes, but older

    seen = record(draft.version, "test", test)
    assert [(run["value"], run["passed"]) for run in seen["runs"]] == [(0.9, True), (0.5, False)]
    assert seen["passed"] is False
    assert gap_codes(draft.version) == ["test_failed"]

    add_run(test, value=0.85)  # newer than both

    seen = record(draft.version, "test", test)
    assert [run["value"] for run in seen["runs"]] == [0.9, 0.5, 0.85]
    assert seen["passed"] is True


def test_with_equal_run_times_the_one_recorded_last_decides():
    """Red if equal run times are ordered by anything but recording order."""
    draft, test, _ = new_test()
    moment = now()
    add_run(test, value=0.9, run_at=moment)
    add_run(test, value=0.5, run_at=moment)

    assert record(draft.version, "test", test)["passed"] is False


@pytest.mark.parametrize("comparator, value, passed", [
    (">=", 0.8, True), (">=", 0.79, False), ("<=", 0.8, True), ("<=", 0.81, False),
])
def test_the_server_computes_pass_or_fail(comparator, value, passed):
    """Red if content.passes mixes up a comparator or its boundary."""
    draft = complete_draft()
    test = add_test(draft.risk, comparator=comparator)

    assert add_run(test, value=value)["passed"] is passed


def test_a_copied_test_refuses_evidence_from_before_the_source_approval():
    """Red if record_run drops the comparison with the source version's approval."""
    draft = approved_system()
    old_run = record(draft.version, "test", draft.test)["runs"][0]["run_at"]
    approved_at = read(draft.version)["approval"]["approved_at"]
    version = reopen(draft.system)["id"]
    copied = read(version)["content"]["risks"][0]["tests"][0]["id"]

    for stale in (old_run, approved_at):
        refused(422, "run_before_copied_approval", "POST", f"/tests/{copied}/runs", "alice", run_body(stale))
    assert record(version, "test", copied)["runs"] == []

    add_run(copied)


# --- Check 7: withdrawn, and outside Article 9 scope -------------------------------------

def withdraw(kind, record_id):
    call("POST", f"/{kind}s/{record_id}/withdraw", "alice", {"reason": "entered in error"})


def test_withdrawn_records_have_no_gaps_and_stay_visible():
    """Red if gaps start counting a withdrawn risk, measure or test."""
    draft = complete_draft()
    risk = add_risk(draft.version, severity=None, residual_acceptable=None)
    add_measure(risk, status="planned")
    add_test(risk)
    measure = add_measure(draft.risk, status="planned")
    test = add_test(draft.risk)
    assert gaps(draft.version) != []

    withdraw("risk", risk)
    withdraw("measure", measure)
    withdraw("test", test)

    assert gaps(draft.version) == []
    gone = record(draft.version, "risk", risk)
    assert gone["withdrawn_reason"] == "entered in error"
    assert (len(gone["measures"]), len(gone["tests"])) == (1, 1)
    assert record(draft.version, "measure", measure)["withdrawn_reason"] == "entered in error"
    assert record(draft.version, "test", test)["withdrawn_reason"] == "entered in error"


def test_a_withdrawn_measure_satisfies_nothing():
    """Red if a withdrawn measure counts as the risk's measure."""
    draft = complete_draft()
    withdraw("measure", draft.measure)

    assert gaps(draft.version) == [("no_measure", "9(2)(d)", "risk", draft.risk)]


def test_a_withdrawn_test_does_not_satisfy_the_testing_requirement():
    """Red if 9(6) accepts a withdrawn test."""
    draft = complete_draft()
    withdraw("test", draft.test)

    assert gaps(draft.version) == [("no_test_run", "9(6)", "version", draft.version)]


@pytest.mark.parametrize("write", [name for name in WRITES if name not in ("change-version", "add-risk")])
def test_nothing_under_a_withdrawn_risk_accepts_changes(write):
    """Red if writable() stops looking at the risk above the record."""
    draft = complete_draft()
    withdraw("risk", draft.risk)
    method, url, body = WRITES[write](draft)
    before = read(draft.version)["fingerprint"]

    refused(409, "withdrawn", method, url, "alice", body)

    assert read(draft.version)["fingerprint"] == before


@pytest.mark.parametrize("kind, write", [
    ("measure", "change-measure"), ("measure", "withdraw-measure"),
    ("test", "change-test"), ("test", "withdraw-test"), ("test", "add-run"),
])
def test_a_withdrawn_measure_or_test_accepts_no_changes(kind, write):
    """Red if writable() stops looking at the record's own withdrawal."""
    draft = complete_draft()
    withdraw(kind, getattr(draft, kind))
    method, url, body = WRITES[write](draft)

    refused(409, "withdrawn", method, url, "alice", body)


def mark_outside(risk):
    call("POST", f"/risks/{risk}/outside-scope", "alice", {"reason": "no design or information can reduce it"})


def test_an_outside_scope_risk_has_no_gaps_until_the_mark_is_removed():
    """Red if gaps apply to a marked risk, or the mark cannot be removed."""
    draft = complete_draft()
    risk = add_risk(draft.version, severity=None, residual_acceptable=None, rationale="")
    mark_outside(risk)

    assert gaps(draft.version) == []
    assert record(draft.version, "risk", risk)["outside_scope_reason"] == (
        "no design or information can reduce it")

    call("POST", f"/risks/{risk}/in-scope", "alice")

    assert gap_codes(draft.version) == [
        "no_measure", "residual_incomplete", "residual_not_acceptable", "risk_not_estimated"]


def test_tests_of_an_outside_scope_risk_do_not_satisfy_the_testing_requirement():
    """Red if 9(6) accepts a test of a marked risk."""
    draft = complete_draft()
    add_measure(add_risk(draft.version))  # a second intended-use risk, untested
    mark_outside(draft.risk)

    assert gaps(draft.version) == [("no_test_run", "9(6)", "version", draft.version)]


def test_copying_keeps_the_scope_mark_and_leaves_withdrawn_records_behind():
    """Red if copy_records copies a withdrawn record or drops the mark."""
    draft = complete_draft()
    marked = add_risk(draft.version, hazard="outside")
    mark_outside(marked)
    withdraw("risk", add_risk(draft.version, hazard="withdrawn risk"))
    withdraw("measure", add_measure(draft.risk, description="withdrawn measure"))
    withdraw("test", add_test(draft.risk, metric="withdrawn test"))
    submit(draft.version)
    approve(draft.version)

    risks = read(reopen(draft.system)["id"])["content"]["risks"]

    assert [(r["hazard"], r["outside_scope_reason"]) for r in risks] == [
        (RISK["hazard"], None), ("outside", "no design or information can reduce it")]
    assert [m["description"] for r in risks for m in r["measures"]] == [MEASURE["description"]]
    assert [t["metric"] for r in risks for t in r["tests"]] == [TEST["metric"]]
