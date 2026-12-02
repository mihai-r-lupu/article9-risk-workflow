"""Acceptance check 1: one case per gap, each with its Article 9 paragraph."""

import pytest

from helpers import (add_run, add_test, approved_system, call, complete_draft, gaps, read, refused,
                     reopen, run_all_tests)


# Each case starts from a draft without gaps, spoils one thing, and returns
# (version, type of the record concerned, id of that record).

def patched(kind, **change):
    def spoil():
        draft = complete_draft()
        record_id = getattr(draft, kind)
        call("PATCH", f"/{kind}s/{record_id}", "alice", change)
        return draft.version, kind, record_id
    return spoil


def empty_note(name):
    def spoil():
        draft = complete_draft()
        call("PATCH", f"/versions/{draft.version}", "alice", {name: ""})
        return draft.version, "version", draft.version
    return spoil


def no_intended_use_risk():
    draft = complete_draft()
    call("PATCH", f"/risks/{draft.risk}", "alice", {"source": "foreseeable_misuse"})
    return draft.version, "version", draft.version


def reopened_for(reason):
    def spoil():
        draft = approved_system()
        version = reopen(draft.system, reason=reason)["id"]
        run_all_tests(version)
        return version, "version", version
    return spoil


def no_test_run():
    draft = complete_draft(test=False)
    return draft.version, "version", draft.version


def no_measure():
    draft = complete_draft(measure=False)
    return draft.version, "risk", draft.risk


def second_test_without_run():
    draft = complete_draft()
    return draft.version, "test", add_test(draft.risk)


def failed_test():
    draft = complete_draft()
    test = add_test(draft.risk)
    add_run(test, value=0.5)
    return draft.version, "test", test


CASES = [
    ("no_intended_use_risk", "9(2)(a)", no_intended_use_risk),
    ("misuse_note_empty", "9(2)(b)", empty_note("misuse_note")),
    ("interaction_note_empty", "9(4)", empty_note("interaction_note")),
    ("deployer_note_empty", "9(5)", empty_note("deployer_note")),
    ("vulnerable_groups_note_empty", "9(9)", empty_note("vulnerable_note")),
    ("post_market_note_empty", "9(2)(c)", reopened_for("post_market_data")),
    ("post_market_note_empty", "9(2)(c)", reopened_for("incident")),
    ("no_test_run", "9(6)", no_test_run),
    ("risk_not_estimated", "9(2)(b)", patched("risk", severity=None)),
    ("risk_not_estimated", "9(2)(b)", patched("risk", likelihood=None)),
    ("no_measure", "9(2)(d)", no_measure),
    ("measure_planned", "9(5)", patched("measure", status="planned")),
    ("residual_incomplete", "9(5)", patched("risk", residual_severity=None)),
    ("residual_incomplete", "9(5)", patched("risk", residual_likelihood=None)),
    ("residual_incomplete", "9(5)", patched("risk", rationale="  ")),
    ("residual_not_acceptable", "9(5)", patched("risk", residual_acceptable=False)),
    ("residual_not_acceptable", "9(5)", patched("risk", residual_acceptable=None)),
    ("test_without_run", "9(8)", second_test_without_run),
    ("test_failed", "9(6)", failed_test),
]
IDS = [
    "intended-use", "misuse", "interaction", "deployer", "vulnerable", "post-market", "incident",
    "no-test-run", "severity", "likelihood", "no-measure", "planned", "residual-severity",
    "residual-likelihood", "rationale", "not-acceptable", "not-marked", "test-without-run", "test-failed",
]


@pytest.mark.parametrize("code, paragraph, spoil", CASES, ids=IDS)
def test_submit_is_refused_and_names_the_gap(code, paragraph, spoil):
    """Red if the one check behind this case is dropped from content.gaps."""
    version, kind, record_id = spoil()

    answer = refused(409, "incomplete", "POST", f"/versions/{version}/submit", "alice")

    listed = [(g["code"], g["paragraph"], g["record"]["type"], g["record"]["id"]) for g in answer["gaps"]]
    assert listed == [(code, paragraph, kind, record_id)]
    assert answer["gaps"][0]["message"].endswith(".")
    assert gaps(version) == listed  # a read shows the same list
    assert read(version)["state"] == "draft"
