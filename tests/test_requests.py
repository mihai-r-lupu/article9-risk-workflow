"""Who is asking, and what an unusable request gets back."""

import pytest

from helpers import client, complete_draft, now, read, refused, shifted


@pytest.mark.parametrize("actor", [None, "   "], ids=["absent", "blank"])
def test_a_change_without_a_name_is_refused(actor):
    """Red if read_actor accepts an empty name."""
    draft = complete_draft()
    before = read(draft.version)["fingerprint"]

    refused(401, "unauthenticated", "PATCH", f"/versions/{draft.version}", actor, {"misuse_note": "x"})
    refused(401, "unauthenticated", "POST", "/systems", actor, {"name": "n", "intended_purpose": "p"})

    assert read(draft.version)["fingerprint"] == before


@pytest.mark.parametrize("method, url, body", [
    ("GET", "/versions/999", None),
    ("PATCH", "/risks/999", {"severity": 1}),
    ("POST", "/measures/999/withdraw", {"reason": "r"}),
    ("PATCH", "/tests/999", {"threshold": 1}),
    ("POST", "/systems/999/versions", {"reason": "incident"}),
    ("GET", "/systems/999/events", None),
    ("GET", "/systems/999/history/verify", None),
    ("GET", "/nowhere", None),
], ids=["version", "risk", "measure", "test", "reopen", "events", "verify", "route"])
def test_an_unknown_record_is_a_404_in_the_same_shape(method, url, body):
    """Red if that lookup, or the shared error shape, is removed."""
    answer = refused(404, "not_found", method, url, "alice", body)

    assert set(answer) == {"code", "message"}


@pytest.mark.parametrize("change", [
    {"treshold": 1}, {"hazard": None}, {"hazard": "   "}, {"severity": 6}, {"severity": "3"},
    {"affects": "reputation"},
], ids=["unknown-field", "null-required", "blank-required", "out-of-range", "text-number", "unknown-choice"])
def test_invalid_input_is_a_422_that_changes_nothing(change):
    """Red if the matching constraint is removed from the request model."""
    draft = complete_draft()
    before = read(draft.version)["fingerprint"]

    answer = refused(422, "invalid_input", "PATCH", f"/risks/{draft.risk}", "alice", change)

    assert set(answer) == {"code", "message"}
    assert read(draft.version)["fingerprint"] == before


def test_a_run_time_without_a_time_zone_is_refused():
    """Red if run_at stops requiring a time zone."""
    draft = complete_draft()
    body = {"value": 1, "run_at": shifted(now(), seconds=0)[:19], "evidence": "e"}

    refused(422, "invalid_input", "POST", f"/tests/{draft.test}/runs", "alice", body)


def test_a_body_that_is_not_json_is_a_422():
    """Red if the validation-error handler is removed."""
    response = client.post("/systems", content="{", headers={"X-Actor": "alice",
                                                            "Content-Type": "application/json"})

    assert (response.status_code, response.json()["code"]) == (422, "invalid_input"), response.text
