"""Piece 3, the monitoring address: keys, and what a tool's results and incidents do.

Each test names its acceptance check. Results and incidents go with a key, never a token. Every
answer is also held by the suite's scans: against /docs, and for secrets (a key is one).
"""

import base64
import hashlib
from datetime import datetime, timedelta, timezone

import psycopg
import pytest

from helpers import (RISK, accepted, account, account_id, add_run, add_test, approval, approve, approved_system,
                     bearer, broken, call, client, complete_draft, events, forge, gap_codes, give_role, keyed, named,
                     new_key, new_system, now, printable, read, record, refused, reopen, result_body, rows,
                     run_all_tests, send, send_incident, send_result, set_aside, shifted, sql, submit,
                     two_approved_versions, verify)
from test_concurrency import outcomes, race
from test_sign_in import closed_routes

INVALID_KEY = {"code": "invalid_key", "message": "Send a live monitoring key."}
SIGN_IN_FIRST = {"code": "unauthenticated", "message": "Sign in first."}
ID_REUSED = {"code": "id_reused", "message": "This id was already sent with other contents. "
                                            "The first one stands, and this attempt is kept in the history."}
SHOWN = {"id", "system_id", "name", "created_by", "created_at", "expires_at", "revoked_by", "revoked_at"}
FAIL = 0.5  # below the helpers' pass mark of 0.8 or more
SENDING = ("/monitoring/results", "/monitoring/incidents")


def answered(response, status=201):
    """The body of a response that must have this status; if not, what came back instead."""
    assert response.status_code == status, (
        f"{response.request.method} {response.request.url.path}: {response.status_code} {printable(response)}")
    return response.json()


def counted(database):
    """What a send can add."""
    return {table: rows(database, f"SELECT count(*) FROM {table}")[0][0]
            for table in ("versions", "runs", "incidents", "events")}


def by_key(event):
    return event["action"], event["actor"], event["actor_key"], event["actor_name"], event["version_id"]


def only_test(version):
    """The one test of a version made by the helpers."""
    return read(version)["content"]["risks"][0]["tests"][0]


def approved_at(version):
    return read(version)["approval"]["approved_at"]


def approve_opened(version, approver="bob"):
    """What people do with a version a failing result opened: say what the data showed, test again
    with a pass, submit, and approve it accepting the failure that no longer decides."""
    call("PATCH", f"/versions/{version}", "alice", {"post_market_note": "The ratio fell; the data drifted."})
    run_all_tests(version)
    submit(version)
    return approve(version, approver, accepted_set_aside=accepted(*set_aside(version)))


def in_review():
    draft = complete_draft()
    submit(draft.version)
    return draft


# --- Check 1: keys -----------------------------------------------------------------------

def test_an_admin_creates_a_key_shown_once_and_stored_only_as_its_hash(database):
    """Red if the key is stored as sent, is shorter than 128 bits, or its answer lacks a field."""
    system = new_system()[0]

    created = new_key(system, days=30)

    assert len(base64.urlsafe_b64decode(created["key"] + "==")) >= 16, "the key has fewer than 128 bits"
    assert set(created) == SHOWN | {"key"}, sorted(created)
    assert ((created["system_id"], created["name"], created["created_by"], created["revoked_by"],
             created["revoked_at"]) == (system, "bias monitor", account_id("admin"), None, None))
    lasts = datetime.fromisoformat(created["expires_at"]) - datetime.fromisoformat(created["created_at"])
    assert lasts == timedelta(days=30), lasts
    stored = str(rows(database, "SELECT k::text FROM monitoring_keys k"))
    as_sent, hashed = created["key"] in stored, hashlib.sha256(created["key"].encode()).hexdigest() in stored
    assert (as_sent, hashed) == (False, True), "(the key as sent, its SHA-256) found in the database"


def test_only_an_admin_creates_or_revokes_a_key_and_that_is_checked_first():
    """Red without the admin check, or with it after the system or the key is looked up."""
    system = new_system()[0]
    key = new_key(system)
    body = {"name": "probe", "days": 1}

    refused(403, "admin_only", "POST", "/systems/999999/monitoring-keys", "alice", body)
    refused(403, "admin_only", "POST", f"/systems/{system}/monitoring-keys", "alice", body)
    refused(403, "admin_only", "POST", "/monitoring-keys/999999/revoke", "alice")
    refused(403, "admin_only", "POST", f"/monitoring-keys/{key['id']}/revoke", "alice")
    missing = refused(404, "not_found", "POST", "/systems/999999/monitoring-keys", "admin", body)

    assert missing["message"] == "Unknown system."
    assert [listed["revoked_at"] for listed in call("GET", f"/systems/{system}/monitoring-keys", "alice")] == [None]


@pytest.mark.parametrize("days, status", [(0, 422), (1, 201), (365, 201), (366, 422), (30.0, 422)],
                         ids=["0", "1", "365", "366", "not-whole"])
def test_a_key_lasts_a_whole_number_of_days_from_1_to_365(days, status):
    """Red if either bound moves, or a fraction is taken."""
    system = new_system()[0]

    response = send("POST", f"/systems/{system}/monitoring-keys", "admin", {"name": "probe", "days": days})

    assert response.status_code == status, printable(response)


def test_the_list_shows_every_key_of_the_system_and_never_a_key(database):
    """Red if the list returns the key or its hash (the scan), drops a revoked or expired key, or mixes systems."""
    system, other = new_system()[0], new_system()[0]
    live, revoked, expired = (new_key(system, name)["id"] for name in ("live", "revoked", "expired"))
    new_key(other)
    call("POST", f"/monitoring-keys/{revoked}/revoke", "admin")
    sql(database, "UPDATE monitoring_keys SET expires_at = now() - interval '1 second' WHERE id = %s", expired)

    listed = call("GET", f"/systems/{system}/monitoring-keys", "reader")

    assert [(key["id"], key["name"]) for key in listed] == [
        (live, "live"), (revoked, "revoked"), (expired, "expired")]
    assert all(set(key) == SHOWN for key in listed), [sorted(key) for key in listed]
    assert listed[1]["revoked_by"] == account_id("admin")
    refused(404, "not_found", "GET", "/systems/999999/monitoring-keys", "reader")


def test_revoking_answers_the_key_then_409_and_an_unknown_key_is_404(database):
    """Red if a second revoke is let through, or an unknown key answers anything but 404."""
    system = new_system()[0]
    key, expired = new_key(system)["id"], new_key(system, "expired")["id"]
    sql(database, "UPDATE monitoring_keys SET expires_at = now() - interval '1 second' WHERE id = %s", expired)

    first = call("POST", f"/monitoring-keys/{key}/revoke", "admin")
    again = refused(409, "key_revoked", "POST", f"/monitoring-keys/{key}/revoke", "admin")
    unknown = refused(404, "not_found", "POST", "/monitoring-keys/999999/revoke", "admin")

    assert (first["id"], first["revoked_by"], first["revoked_at"] is not None) == (key, account_id("admin"), True)
    assert set(first) == SHOWN, sorted(first)
    assert (again["message"], unknown["message"]) == ("This key is already revoked.", "Unknown key.")
    assert call("POST", f"/monitoring-keys/{expired}/revoke", "admin")["revoked_at"] is not None


# --- Check 2: a key only sends -----------------------------------------------------------

def no_header(database, key):
    return {}


def another_scheme(database, key):
    return {"Authorization": f"Token {key['key']}"}


def persons_live_token(database, key):
    return bearer(account("alice")["token"])


def unknown_key(database, key):
    return bearer("not-a-key")


def revoked_key(database, key):
    call("POST", f"/monitoring-keys/{key['id']}/revoke", "admin")
    return keyed(key)


def expired_key(database, key):
    sql(database, "UPDATE monitoring_keys SET expires_at = now() - interval '1 second' WHERE id = %s", key["id"])
    return keyed(key)


NOT_A_LIVE_KEY = [no_header, another_scheme, persons_live_token, unknown_key, revoked_key, expired_key]


@pytest.mark.parametrize("credentials", NOT_A_LIVE_KEY, ids=[c.__name__ for c in NOT_A_LIVE_KEY])
def test_a_sending_route_takes_only_a_live_key(database, credentials):
    """Red if expiry or revocation is skipped, a person's token is taken, or the check runs inside the
    handler: no body is sent, so a check there would answer 422 first."""
    headers = credentials(database, new_key(new_system()[0]))

    for url in SENDING:
        response = client.post(url, headers=headers)
        seen = (response.status_code, response.json(), response.headers.get("WWW-Authenticate"))
        assert seen == (401, INVALID_KEY, "Bearer"), f"{url}: {seen}"


def test_a_live_key_is_refused_on_every_route_that_asks_for_a_token():
    """From the app's route table, so a route added later is here too. Red if the sign-in check takes a key."""
    key = new_key(new_system()[0])
    routes = closed_routes()
    assert {("GET", "/systems/999999/monitoring-keys"), ("POST", "/monitoring-keys/999999/revoke")} <= set(routes)
    assert not {("POST", url) for url in SENDING} & set(routes)

    for method, url in routes:
        response = client.request(method, url, headers=keyed(key))
        body = response.json() if response.content else None
        seen = (response.status_code, body, response.headers.get("WWW-Authenticate"))
        assert seen == (401, SIGN_IN_FIRST, "Bearer"), f"{method} {url}: {seen}"


# --- Check 3: one system -----------------------------------------------------------------

@pytest.mark.parametrize("named_test", ["no-such-test", "another-systems-test"])
def test_a_test_that_is_no_test_of_the_keys_system_is_unknown_and_nothing_changes(database, named_test):
    """Red if the test is found without the key's system."""
    mine, theirs = approved_system(), approved_system()
    key = new_key(mine.system)
    test = 999999 if named_test == "no-such-test" else theirs.test
    before = counted(database), events(theirs.system), call("GET", "/systems", "reader")

    found = answered(send_result(key, test, value=FAIL), 404)

    assert found == {"code": "not_found", "message": "Unknown test."}
    assert (counted(database), events(theirs.system), call("GET", "/systems", "reader")) == before


def test_an_id_used_in_another_system_is_new_in_this_one():
    """Red if a result_id or incident_id is looked up without the system."""
    mine, theirs = approved_system(), approved_system()
    theirs_key, my_key = new_key(theirs.system), new_key(mine.system)
    answered(send_result(theirs_key, theirs.test, result_id="shared id"))
    answered(send_incident(theirs_key, incident_id="shared id"))
    theirs_seen = events(theirs.system)

    result = answered(send_result(my_key, mine.test, value=FAIL, result_id="shared id"))
    incident = answered(send_incident(my_key, "Another summary.", incident_id="shared id"))

    assert (result["test"], result["outcome"]) == (mine.test, "opened_version")
    assert (incident["summary"], incident["version"]) == ("Another summary.", result["version"])
    assert events(theirs.system) == theirs_seen


# --- Check 4: the newest version approved, a pass ----------------------------------------

def test_a_pass_on_an_approved_version_is_kept_in_the_history_only(database):
    """Red if a pass opens a version, adds a run, or is kept outside the history."""
    draft = approved_system()
    key = new_key(draft.system)
    seen, before = events(draft.system), counted(database)
    measured = now()

    sent = answered(send_result(key, draft.test, value=0.9, measured_at=measured, result_id="r-1"))

    result = {"result_id": "r-1", "test": draft.test, "test_id": draft.test, "value": 0.9,
              "measured_at": measured, "received_at": sent["received_at"], "passed": True}
    assert sent == {**result, "outcome": "kept_in_history", "version": {"id": draft.version, "number": 1},
                    "run": None}
    written = events(draft.system)[len(seen):]
    assert [by_key(event) for event in written] == [
        ("result_kept", None, key["id"], "bias monitor", draft.version)]
    assert written[0]["data"] == result
    assert counted(database) == {**before, "events": before["events"] + 1}
    assert verify(draft.system)["ok"] is True


# --- Check 5: the newest version approved, a failure -------------------------------------

def test_journey_a_failure_on_an_approved_version_opens_one_that_is_due_until_approved(database):
    """A journey. Red if the run goes to the approved version, the reason is not post_market_data,
    or the opened version is left off the reviews due."""
    dated = approved_system()  # a review due today, on a system listed before the one monitored
    today = datetime.now(timezone.utc).date().isoformat()
    sql(database, "UPDATE versions SET next_review_date = %s WHERE id = %s", today, dated.version)
    draft = approved_system()
    key = new_key(draft.system)
    source = read(draft.version)
    measured = now()

    sent = answered(send_result(key, draft.test, value=FAIL, measured_at=measured))
    opened = read(sent["version"]["id"])
    copy = only_test(opened["id"])

    assert (sent["outcome"], sent["version"]["number"], sent["passed"]) == ("opened_version", 2, False)
    assert (opened["state"], opened["content"]["reason"], opened["content"]["post_market_note"]) == (
        "draft", "post_market_data", "")
    assert opened["content"]["misuse_note"] == source["content"]["misuse_note"]
    assert (copy["id"], copy["copied_from_id"]) == (sent["test_id"], draft.test)
    assert [(run["id"], run["value"], run["recorded_by"], run["sent_by"], run["run_at"], run["recorded_at"])
            for run in copy["runs"]] == [
        (sent["run"], FAIL, None, {"id": key["id"], "name": "bias monitor"}, measured, sent["received_at"])]
    assert {"test_failed", "post_market_note_empty"} <= set(gap_codes(opened["id"]))
    assert only_test(draft.version)["runs"] == source["content"]["risks"][0]["tests"][0]["runs"]
    assert verify(draft.system)["ok"] is True
    scheduled = {"system_id": dated.system, "name": "CV ranking", "version_id": dated.version, "number": 1,
                 "next_review_date": today, "due": "review_date", "key": None}
    assert call("GET", "/reviews/due", "reader") == [
        {"system_id": draft.system, "name": "CV ranking", "version_id": opened["id"], "number": 2,
         "next_review_date": None, "due": "monitoring", "key": {"id": key["id"], "name": "bias monitor"}},
        scheduled,
    ]

    approve_opened(opened["id"])

    assert call("GET", "/reviews/due", "reader") == [scheduled]
    assert verify(draft.system)["ok"] is True


# --- Check 6: a draft open ---------------------------------------------------------------

@pytest.mark.parametrize("which", ["version-1", "a-later-version"])
def test_a_result_is_added_to_the_open_draft(which):
    """Red if a version is opened whatever the state."""
    if which == "version-1":
        draft = complete_draft()
        version, test = draft.version, draft.test
    else:
        draft = approved_system()
        version = reopen(draft.system)["id"]
        test = only_test(version)["id"]
    key = new_key(draft.system)

    sent = answered(send_result(key, test))

    number = read(version)["number"]
    assert (sent["outcome"], sent["version"], sent["test_id"]) == ("added", {"id": version, "number": number}, test)
    assert [run["id"] for run in only_test(version)["runs"]][-1] == sent["run"]
    assert len(call("GET", "/systems", "reader")[0]["versions"]) == number


# --- Check 7: a version in review --------------------------------------------------------

def test_a_result_sends_a_version_in_review_back_and_is_added_so_the_approver_reads_it():
    """Red if the run is added without sending the version back, or sent back without the run."""
    draft = in_review()
    key = new_key(draft.system)
    quoted = approval(draft.version)

    sent = answered(send_result(key, draft.test))

    seen = read(draft.version)
    assert (sent["outcome"], seen["state"]) == ("sent_back_and_added", "draft")
    back = seen["changes_requested"]
    assert (back["by"], back["by_key"], back["by_name"], back["reason"]) == (
        None, key["id"], "bias monitor", "New result from bias monitor.")
    last = only_test(draft.version)["runs"][-1]["id"]
    assert last == sent["run"], f"the version's last run is {last}, not the result's run {sent['run']}"
    refused(409, "wrong_state", "POST", f"/versions/{draft.version}/approve", "bob", quoted)
    submit(draft.version)
    refused(409, "stale_fingerprint", "POST", f"/versions/{draft.version}/approve", "bob", quoted)


# --- Check 8: at the same moment ---------------------------------------------------------

def sending_result(key, test, **fields):
    return "POST", "/monitoring/results", None, result_body(test, **fields), keyed(key)


def test_two_failures_at_the_same_moment_open_one_version_holding_both(database):
    """Red if the state is read before the system lock is taken."""
    draft = approved_system()
    key = new_key(draft.system)

    responses = race(database, sending_result(key, draft.test, value=FAIL),
                     sending_result(key, draft.test, value=0.6))

    assert outcomes(responses) == [(201, None), (201, None)]
    first, second = (response.json() for response in responses)
    assert (first["outcome"], second["outcome"]) == ("opened_version", "added")
    assert first["version"] == second["version"]
    assert [run["value"] for run in only_test(first["version"]["id"])["runs"]] == [FAIL, 0.6]
    assert len(call("GET", "/systems", "reader")[0]["versions"]) == 2


def test_one_result_sent_twice_at_the_same_moment_is_taken_once(database):
    """Red if the id is looked up before the system lock is taken."""
    draft = approved_system()
    key = new_key(draft.system)
    request = sending_result(key, draft.test, value=FAIL)
    before = counted(database)

    responses = race(database, request, request)

    assert [response.status_code for response in responses] == [201, 201], [r.text for r in responses]
    assert responses[0].content == responses[1].content
    assert counted(database)["runs"] == before["runs"] + 1


@pytest.mark.parametrize("first", ["result", "approval"])
def test_a_result_and_an_approval_at_the_same_moment_never_skip_the_result(database, first):
    """Red if the state is read before the system lock: a result taken first must stop the approval,
    and one taken after it must open the next version."""
    draft = in_review()
    key = new_key(draft.system)
    requests = {
        "result": sending_result(key, draft.test, value=FAIL, measured_at=shifted(now(), seconds=30)),
        "approval": ("POST", f"/versions/{draft.version}/approve", "bob", approval(draft.version)),
    }
    order = ["result", "approval"] if first == "result" else ["approval", "result"]

    responses = dict(zip(order, race(database, *(requests[name] for name in order))))

    result = responses["result"].json()
    if first == "result":
        assert (result["outcome"], outcomes([responses["approval"]])) == ("sent_back_and_added",
                                                                          [(409, "wrong_state")])
        assert read(draft.version)["state"] == "draft"
    else:
        assert (responses["approval"].status_code, result.get("outcome")) == (200, "opened_version"), result
        assert result["version"]["number"] == 2
    assert verify(draft.system)["ok"] is True


# --- Check 9: sent again, the same contents ----------------------------------------------

def test_journey_a_result_sent_again_gets_the_first_answer_and_adds_nothing(database):
    """A journey. Red if a resend adds a run, or its answer is built from what is there now."""
    draft = approved_system()
    key, backup = new_key(draft.system), new_key(draft.system, "backup monitor")
    measured = now()
    body = {"value": FAIL, "measured_at": measured, "result_id": "r-1"}
    first = send_result(key, draft.test, **body)
    assert first.status_code == 201, first.text
    elsewhere = datetime.fromisoformat(measured).astimezone(timezone(timedelta(hours=2))).isoformat()

    def again(sender, **changes):
        before = counted(database)
        response = send_result(sender, draft.test, **{**body, **changes})
        assert (response.status_code, response.content) == (201, first.content), printable(response)
        assert counted(database) == before

    again(key)
    again(key, measured_at=elsewhere)
    again(backup)
    approve_opened(first.json()["version"]["id"])
    again(key)
    assert verify(draft.system)["ok"] is True


def test_an_incident_sent_again_gets_the_first_answer_and_adds_nothing(database):
    """Red if a resend adds an incident, or its answer is built from what is there now."""
    draft = complete_draft()
    key, backup = new_key(draft.system), new_key(draft.system, "backup monitor")
    first = send_incident(key, incident_id="i-1")
    submit(draft.version)
    before = counted(database)

    again = send_incident(backup, incident_id="i-1")

    assert (again.status_code, again.content) == (201, first.content), again.text
    assert (counted(database), read(draft.version)["state"]) == (before, "in_review")


# --- Check 10: sent again, other contents ------------------------------------------------

@pytest.mark.parametrize("sender", ["the-same-key", "a-new-key"])
def test_a_failure_resent_as_a_pass_is_refused_the_failure_stands_and_the_attempt_is_kept(sender):
    """Red if the pass replaces the failure, the refusal keeps nothing, or ids are unique per key."""
    draft = approved_system()
    key = new_key(draft.system)
    first = answered(send_result(key, draft.test, value=FAIL, result_id="r-1"))
    opened = first["version"]["id"]
    resender = key if sender == "the-same-key" else new_key(draft.system, "new monitor")
    seen = events(draft.system)
    measured = now()

    refusal = answered(send_result(resender, draft.test, value=0.9, measured_at=measured, result_id="r-1"), 409)

    assert refusal == ID_REUSED
    assert only_test(opened)["passed"] is False and "test_failed" in gap_codes(opened)
    written = events(draft.system)[len(seen):]
    assert [by_key(event) for event in written] == [
        ("resend_refused", None, resender["id"], resender["name"], opened)]
    assert written[0]["data"] == {"kind": "result", "result_id": "r-1", "test": draft.test, "value": 0.9,
                                  "measured_at": measured}
    assert verify(draft.system)["ok"] is True


@pytest.mark.parametrize("sender", ["the-same-key", "a-new-key"])
def test_an_incident_resent_with_another_summary_is_refused_and_the_attempt_is_kept(sender):
    """Red if the second summary replaces the first, or the refusal keeps nothing."""
    draft = complete_draft()
    key = new_key(draft.system)
    answered(send_incident(key, "First summary.", incident_id="i-1"))
    resender = key if sender == "the-same-key" else new_key(draft.system, "new monitor")
    seen = events(draft.system)

    refusal = answered(send_incident(resender, "Second summary.", incident_id="i-1"), 409)

    assert refusal == ID_REUSED
    assert [incident["summary"] for incident in read(draft.version)["content"]["incidents"]] == ["First summary."]
    written = events(draft.system)[len(seen):]
    assert [(by_key(event), event["data"]) for event in written] == [
        (("resend_refused", None, resender["id"], resender["name"], draft.version),
         {"kind": "incident", "incident_id": "i-1", "summary": "Second summary."})]


# --- Check 11: a refused result changes nothing ------------------------------------------

def withdrawn_in_the_draft():
    draft = complete_draft()
    call("POST", f"/tests/{draft.test}/withdraw", "alice", {"reason": "Wrong metric."})
    return draft.system, draft.test, 1


def under_a_withdrawn_risk():
    draft = complete_draft()
    call("POST", f"/risks/{draft.risk}/withdraw", "alice", {"reason": "Not a risk."})
    return draft.system, draft.test, 1


def withdrawn_in_an_earlier_version():
    draft = approved_system()
    second = reopen(draft.system)["id"]
    copied = only_test(second)
    replacement = add_test(read(second)["content"]["risks"][0]["id"])
    add_run(replacement)
    call("POST", f"/tests/{copied['id']}/withdraw", "alice", {"reason": "Replaced."})
    submit(second)
    approve(second, accepted_set_aside=accepted(*set_aside(second)))
    reopen(draft.system)
    return draft.system, draft.test, 2


WITHDRAWN = [withdrawn_in_the_draft, under_a_withdrawn_risk, withdrawn_in_an_earlier_version]


@pytest.mark.parametrize("case", WITHDRAWN, ids=[c.__name__ for c in WITHDRAWN])
def test_a_withdrawn_test_takes_no_results_and_says_where_it_was_withdrawn(database, case):
    """Red if a withdrawn test, a test under a withdrawn risk, or a test whose copies stopped takes a result."""
    system, test, number = case()
    key = new_key(system)
    before = counted(database)

    found = answered(send_result(key, test, value=FAIL), 409)

    assert found == {"code": "test_withdrawn",
                     "message": f"This test, or its risk, was withdrawn in version {number}, so it takes no results."}
    assert counted(database) == before


def before_its_pass_mark():
    draft = complete_draft()
    mark = record(draft.version, "test", draft.test)["pass_mark_set_at"]
    return draft, draft.test, shifted(mark, seconds=-1), "run_before_pass_mark"


def in_the_future():
    draft = complete_draft()
    return draft, draft.test, shifted(now(), minutes=2), "run_in_future"


def passing_at_the_newest_approval():
    draft = approved_system()
    return draft, draft.test, approved_at(draft.version), "run_before_copied_approval"


def in_the_future_while_in_review():
    draft = in_review()
    return draft, draft.test, shifted(now(), minutes=2), "run_in_future"


DATED_WRONG = [before_its_pass_mark, in_the_future, passing_at_the_newest_approval, in_the_future_while_in_review]


@pytest.mark.parametrize("case", DATED_WRONG, ids=[c.__name__ for c in DATED_WRONG])
def test_a_result_the_run_rules_refuse_changes_nothing_and_its_id_stays_free(database, case):
    """Red if refused ids are kept, or the date of the newest approval is checked only for failures."""
    draft, test, measured, code = case()
    key = new_key(draft.system)
    state, before = read(draft.version)["state"], counted(database)

    refusal = answered(send_result(key, test, value=0.9, measured_at=measured, result_id="r-1"), 422)

    assert refusal["code"] == code
    assert (counted(database), read(draft.version)["state"]) == (before, state)
    answered(send_result(key, test, value=0.9, measured_at=now(), result_id="r-1"))


# --- Check 12: one test across versions --------------------------------------------------

def test_a_tests_id_in_any_earlier_version_lands_on_its_copy_in_the_open_one():
    """Red if the test is looked up in the current version only."""
    first, second = two_approved_versions()
    third = reopen(first.system)["id"]
    key = new_key(first.system)

    landed = [answered(send_result(key, test))["test_id"] for test in (first.test, only_test(second)["id"])]

    assert landed == [only_test(third)["id"]] * 2


# --- Check 13: incidents -----------------------------------------------------------------

def test_an_incident_on_an_approved_version_opens_one_for_an_incident():
    """Red if the incident is not part of the version read, or the version opens for another reason."""
    draft = approved_system()
    key = new_key(draft.system)

    sent = answered(send_incident(key, incident_id="i-1"))

    opened = read(sent["version"]["id"])
    incident = {name: sent[name] for name in ("id", "incident_id", "summary", "sent_by", "received_at")}
    assert (sent["outcome"], sent["version"]["number"]) == ("opened_version", 2)
    assert (incident["incident_id"], incident["sent_by"]) == ("i-1", {"id": key["id"], "name": "bias monitor"})
    assert set(sent) == set(incident) | {"outcome", "version"}
    assert (opened["content"]["reason"], opened["content"]["incidents"]) == ("incident", [incident])
    assert "post_market_note_empty" in gap_codes(opened["id"])
    assert [by_key(event) for event in events(draft.system)[-2:]] == [
        (action, None, key["id"], "bias monitor", opened["id"]) for action in ("version_opened", "incident_reported")]
    assert events(draft.system)[-1]["data"] == incident


def test_an_incident_is_added_to_a_draft_and_an_approval_of_what_was_read_before_is_refused():
    """Red if incidents are left out of the fingerprint, or an incident opens a version whatever the state."""
    draft = complete_draft()
    key = new_key(draft.system)
    quoted = approval(draft.version)

    sent = answered(send_incident(key))

    assert (sent["outcome"], sent["version"]) == ("added", {"id": draft.version, "number": 1})
    assert len(call("GET", "/systems", "reader")[0]["versions"]) == 1
    submit(draft.version)
    refused(409, "stale_fingerprint", "POST", f"/versions/{draft.version}/approve", "bob", quoted)


def test_an_incident_sends_a_version_in_review_back_first():
    """Red if the incident is added to a version in review."""
    draft = in_review()
    key = new_key(draft.system)

    sent = answered(send_incident(key))

    seen = read(draft.version)
    assert (sent["outcome"], seen["state"], seen["changes_requested"]["reason"]) == (
        "sent_back_and_added", "draft", "New incident from bias monitor.")
    assert [incident["id"] for incident in seen["content"]["incidents"]] == [sent["id"]]


def test_an_incident_stays_with_its_version():
    """Red if incidents are copied to the next version."""
    draft = complete_draft()
    key = new_key(draft.system)
    sent = answered(send_incident(key))
    submit(draft.version)
    approve(draft.version)

    later = reopen(draft.system)

    assert later["content"]["incidents"] == []
    assert [incident["id"] for incident in read(draft.version)["content"]["incidents"]] == [sent["id"]]


# --- Check 14: never work, never an account ----------------------------------------------

@pytest.mark.parametrize("approver", ["bob", "the-admin-who-created-the-key"])
def test_what_a_key_does_never_counts_as_anyones_work(approver):
    """Red if a key's actions are recorded under the admin who created it."""
    draft = approved_system()
    named("keyadmin", "keyadmin", admin=True)  # a second admin, who writes nothing on the system
    key = new_key(draft.system, admin="keyadmin")
    opened = answered(send_result(key, draft.test, value=FAIL))["version"]["id"]
    answered(send_incident(key))
    answered(send_result(key, draft.test, value=0.6))

    who = "bob" if approver == "bob" else "keyadmin"
    # Roles' rule: the approver role goes only to someone who never wrote on the system.
    assert give_role(draft.system, who, "approver"), f"{who} could not be given the approver role"
    approved = approve_opened(opened, who)

    assert approved["state"] == "approved"
    keyed_events = [by_key(event) for event in events(draft.system) if event["actor_key"] is not None]
    assert {event[1:4] for event in keyed_events} == {(None, key["id"], "bias monitor")}
    assert [event[0] for event in keyed_events] == [
        "version_opened", "run_recorded", "incident_reported", "run_recorded"]


@pytest.mark.parametrize("changed", ["the-key", "its-name"])
def test_a_key_event_changed_in_the_database_does_not_match_its_hash(database, changed):
    """Red if the key, or its name, is left out of the hash."""
    draft = approved_system()
    key, other = new_key(draft.system), new_key(draft.system, "other monitor")
    answered(send_result(key, draft.test))
    event = events(draft.system)[-1]["id"]
    statement, params = {
        "the-key": ("UPDATE events SET actor_key = %s WHERE id = %s", [other["id"], event]),
        "its-name": ("UPDATE events SET actor_name = 'mallory' WHERE id = %s", [event]),
    }[changed]

    with psycopg.connect(database) as connection:
        connection.execute("ALTER TABLE events DISABLE TRIGGER USER")
        assert connection.execute(statement, params).rowcount == 1

    assert verify(draft.system) == broken(f"Event {event} does not match its hash.")


@pytest.mark.parametrize("table, who", [
    ("events", "both"), ("events", "neither"), ("runs", "both"), ("runs", "neither"),
    ("versions", "both"), ("versions", "neither"),
])
def test_the_database_refuses_a_row_by_both_an_account_and_a_key_or_by_neither(database, table, who):
    """Red if the check that exactly one acted is dropped from schema.sql."""
    draft = complete_draft()
    key = new_key(draft.system)
    account, key_id, name = (account_id("alice"), key["id"], "x") if who == "both" else (None, None, None)
    company = rows(database, "SELECT company_id FROM systems WHERE id = %s", draft.system)[0][0]
    statements = {
        "events": ("INSERT INTO events (company_id, system_id, version_id, actor, actor_key, actor_name, action, "
                   "data, at, previous_hash, hash) VALUES (%s, %s, %s, %s, %s, 'x', 'run_recorded', '{}', now(), "
                   "'x', 'x')", [company, draft.system, draft.version, account, key_id]),
        "runs": ("INSERT INTO runs (company_id, test_id, value, run_at, evidence, recorded_by, sent_by, "
                 "sent_by_name, recorded_at) VALUES (%s, %s, 0.9, now(), 'e', %s, %s, %s, now())",
                 [company, draft.test, account, key_id, name]),
        "versions": ("INSERT INTO versions (company_id, system_id, number, state, reason, intended_purpose, "
                     "opened_by, opened_by_key) VALUES (%s, %s, 2, 'superseded', 'incident', 'x', %s, %s)",
                     [company, draft.system, account, key_id]),
    }

    with psycopg.connect(database) as connection:
        with pytest.raises(psycopg.errors.CheckViolation) as refusal:
            connection.execute(*statements[table])

    assert refusal.value.diag.constraint_name == {
        "events": "events_one_actor", "runs": "runs_one_recorder", "versions": "versions_one_opener"}[table]


# --- Check 15: the history check knows what a key can do ---------------------------------

CANNOT = "Event {} was made by a monitoring key, which cannot do that."
COULD_NOT = "Event {} could not have happened at that point."


@pytest.mark.parametrize("action, data, problem", [
    ("version_submitted", {}, CANNOT), ("version_approved", {}, CANNOT), ("risk_added", {}, CANNOT),
    ("result_kept", ["not", "an", "object"], COULD_NOT),
], ids=["version_submitted", "version_approved", "risk_added", "result_kept-whose-data-is-no-object"])
def test_an_event_a_key_could_not_have_made_is_reported(database, action, data, problem):
    """Red if the history check does not look at what a key did, or skips the data of an action
    that changes no version state."""
    draft = complete_draft()
    key = new_key(draft.system)
    event = forge(database, draft.version, action, data, key=key)

    assert verify(draft.system) == broken(problem.format(event))


# --- Check 16: what /docs shows ----------------------------------------------------------

@pytest.mark.parametrize("url", ["/systems/{}/monitoring-keys", *SENDING])
def test_an_unreadable_body_to_a_new_route_is_a_published_400(url):
    """Red if the 400 is not listed for the route (the scan)."""
    system = new_system()[0]
    key = new_key(system)
    headers = {**(bearer(account("admin")["token"]) if "{}" in url else keyed(key)),
               "Content-Type": "application/json"}

    response = client.post(url.format(system), content=b'{"summary": "\xff"}', headers=headers)

    assert (response.status_code, response.json()["code"]) == (400, "http_error"), printable(response)


@pytest.mark.parametrize("method, url", [
    ("POST", "/systems/x/monitoring-keys"), ("GET", "/systems/x/monitoring-keys"),
    ("POST", "/monitoring-keys/x/revoke"),
])
def test_a_new_route_given_a_path_that_is_no_id_is_a_published_422(method, url):
    """Red if the 422 is not listed for the route (the scan)."""
    refused(422, "invalid_input", method, url, "admin", {"name": "probe", "days": 1} if method == "POST" else None)


# --- Text the database cannot store (Behaviour: a result) --------------------------------

def test_a_result_or_incident_that_cannot_be_stored_is_a_422(database):
    """Red if the text reaches the database unchecked: a 500. Over 200 characters would not fit the index."""
    draft = complete_draft()
    key = new_key(draft.system)
    before = counted(database)

    for response in (send_result(key, draft.test, result_id="r\x00"),
                     send_result(key, draft.test, result_id="r" * 201),
                     send_incident(key, incident_id="i\x00"), send_incident(key, "nul \x00 in it")):
        assert (response.status_code, response.json()["code"]) == (422, "invalid_input"), printable(response)
    assert counted(database) == before
    assert answered(send_result(key, draft.test, result_id="🙂" * 200))["result_id"] == "🙂" * 200


# --- Check 17: a sent run's evidence -----------------------------------------------------

def test_journey_a_sent_run_is_evidenced_by_its_id_and_the_versions_after_it_work(database):
    """A journey. Red if a sent run's evidence is left empty or is the key's name."""
    draft = approved_system()
    key = new_key(draft.system)
    sent = answered(send_result(key, draft.test, value=FAIL, result_id="r-1"))
    second = sent["version"]["id"]
    assert only_test(second)["runs"][0]["evidence"] == "r-1"
    approve_opened(second)

    third = reopen(draft.system)["id"]
    again = answered(send_result(key, only_test(third)["id"], value=FAIL, result_id="r-2"))

    assert again["version"]["id"] == third
    assert [kind for kind, _ in set_aside(third)] == []
    approve_opened(third)
    assert verify(draft.system)["ok"] is True


# --- Check 18: a failure measured before the newest approval -----------------------------

def late_in_the_approved_version():
    draft = approved_system()
    return draft, draft.version, draft.test


def late_in_a_draft():
    draft = approved_system()
    version = reopen(draft.system)["id"]
    return draft, version, only_test(version)["id"]


def late_in_review():
    draft, version, test = late_in_a_draft()
    run_all_tests(version)
    submit(version)
    return draft, version, test


LATE = [late_in_the_approved_version, late_in_a_draft, late_in_review]


@pytest.mark.parametrize("case", LATE, ids=[c.__name__ for c in LATE])
def test_a_late_failure_is_refused_and_kept_on_the_newest_approval_once(database, case):
    """Red if the kept event is rolled back with the refusal, a late pass is kept too, or the id is
    left unused so that a resend keeps it twice."""
    draft, version, test = case()
    key = new_key(draft.system)
    measured = approved_at(draft.version)
    state, seen, before = read(version)["state"], events(draft.system), counted(database)

    passing = answered(send_result(key, test, value=0.9, measured_at=measured), 422)
    assert (passing["code"], counted(database)) == ("run_before_copied_approval", before)
    late = send_result(key, test, value=FAIL, measured_at=measured, result_id="late")

    assert answered(late, 422) == passing
    written = events(draft.system)[len(seen):]
    assert [by_key(event) for event in written] == [
        ("late_failure_kept", None, key["id"], "bias monitor", draft.version)]
    data = written[0]["data"]
    assert (data["value"], data["measured_at"], data["passed"], data["test_id"]) == (FAIL, measured, False, test)
    assert (counted(database), read(version)["state"]) == ({**before, "events": before["events"] + 1}, state)
    assert verify(draft.system)["ok"] is True

    again = send_result(key, test, value=FAIL, measured_at=measured, result_id="late")
    assert (again.status_code, again.content) == (422, late.content)
    assert counted(database) == {**before, "events": before["events"] + 1}
    assert answered(send_result(key, test, value=0.6, measured_at=measured, result_id="late"), 409) == ID_REUSED

