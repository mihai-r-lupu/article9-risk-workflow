"""Acceptance check 11: reopening."""

import pytest

from helpers import (RISK, accepted, add_measure, add_risk, add_test, approve, approved_system, call,
                     complete_draft, gap_codes, read, record, refused, reopen, run_all_tests, submit)


@pytest.mark.parametrize("body", [{}, {"reason": "initial"}, {"reason": "because"}],
                         ids=["missing", "initial", "unknown"])
def test_reopening_needs_one_of_the_four_later_reasons(body):
    """Red if the reason becomes optional or `initial` is allowed."""
    draft = approved_system()

    refused(422, "invalid_input", "POST", f"/systems/{draft.system}/versions", "alice", body)

    assert reopen(draft.system)["number"] == 2  # nothing was opened by the refused request


def test_reopening_is_refused_while_a_version_is_open():
    """Red if reopen stops looking for a draft or in-review version."""
    draft = approved_system()
    version = reopen(draft.system)["id"]
    again = ("POST", f"/systems/{draft.system}/versions", "alice", {"reason": "incident"})

    refused(409, "open_version_exists", *again)

    run_all_tests(version)
    submit(version)
    refused(409, "open_version_exists", *again)


def test_reopening_copies_the_assessment_without_results():
    """Red if copy_records copies runs, or the text copying changes."""
    draft = complete_draft()
    call("PATCH", f"/versions/{draft.version}", "alice", {"post_market_note": "Not to be copied."})
    outside = add_risk(draft.version, hazard="outside")
    add_measure(outside)
    add_test(outside)
    call("POST", f"/risks/{outside}/outside-scope", "alice", {"reason": "9(3)"})
    submit(draft.version)
    approve(draft.version, accepted_set_aside=accepted(("outside_scope_risk", outside)))
    source = read(draft.version)

    new = reopen(draft.system, reason="substantial_modification")
    copy = new["content"]

    assert (new["number"], new["state"], new["approval"]) == (2, "draft", None)
    assert copy["reason"] == "substantial_modification"
    for name in ("intended_purpose", "misuse_note", "interaction_note", "deployer_note", "vulnerable_note"):
        assert copy[name] == source["content"][name], name
    assert copy["post_market_note"] == ""

    def without(item, *names):
        return {key: value for key, value in item.items() if key not in names}

    pairs = list(zip(source["content"]["risks"], copy["risks"], strict=True))
    assert len(pairs) == 2
    for old, copied in pairs:
        assert without(copied, "id", "measures", "tests") == without(old, "id", "measures", "tests")
        assert [without(m, "id") for m in copied["measures"]] == [without(m, "id") for m in old["measures"]]
        for old_test, test in zip(old["tests"], copied["tests"], strict=True):
            mark = {name: old_test[name] for name in ("metric", "comparator", "threshold")}
            assert {name: test[name] for name in mark} == mark
            assert test["pass_mark_set_at"] == old_test["pass_mark_set_at"]
            assert (test["copied_from_id"], test["previous_pass_mark"]) == (old_test["id"], mark)
            assert (test["runs"], test["passed"]) == ([], None)
    assert gap_codes(new["id"]) == ["no_test_run", "test_without_run"]
    assert read(draft.version)["fingerprint"] == source["approval"]["approved_fingerprint"]


def test_a_changed_pass_mark_on_a_copy_still_shows_the_previous_one():
    """Red if the previous pass mark is read from the copied test itself."""
    draft = approved_system()
    version = reopen(draft.system)["id"]
    copied = read(version)["content"]["risks"][0]["tests"][0]["id"]

    call("PATCH", f"/tests/{copied}", "alice", {"threshold": 0.9, "comparator": "<="})

    seen = record(version, "test", copied)
    assert (seen["threshold"], seen["comparator"]) == (0.9, "<=")
    assert seen["previous_pass_mark"] == {"metric": "selection rate ratio", "comparator": ">=",
                                          "threshold": 0.8}
    assert record(version, "risk", read(version)["content"]["risks"][0]["id"])["hazard"] == RISK["hazard"]
