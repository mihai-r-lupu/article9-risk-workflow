"""Roles per AI system, checks 1 to 6: a writer or an approver on each system, never both, over time.

`roles=False` sends as a person exactly as they stand, with no role given first. Every refusal
the tests expect is compared as (status, code), and its message where the brief words it.
"""

import psycopg
import pytest

from app import roles
from app.main import app
from helpers import (MEASURE, RISK, ROUTES, TEST, account, account_id, approval, approve, approved_system, call, client,
                     complete_draft, events, forge_role, give_role, impossible, new_system, read, refused, run_body,
                     send, send_back, submit, two_approved_versions, verify)
from test_concurrency import outcomes, race
from test_signed_off import approve_by_sql

NOT_HELD = "Version 1 was approved by someone who was not its approver at the time."
BODIES = {  # one request a person could make on each writer and approver route
    ("POST", "/systems/{system_id}/versions"): lambda: {"reason": "incident"},
    ("PATCH", "/versions/{version_id}"): lambda: {"misuse_note": "changed"},
    ("POST", "/versions/{version_id}/submit"): lambda: None,
    ("POST", "/versions/{version_id}/risks"): lambda: RISK,
    ("PATCH", "/risks/{risk_id}"): lambda: {"hazard": "changed"},
    ("POST", "/risks/{risk_id}/withdraw"): lambda: {"reason": "r"},
    ("POST", "/risks/{risk_id}/outside-scope"): lambda: {"reason": "r"},
    ("POST", "/risks/{risk_id}/in-scope"): lambda: None,
    ("POST", "/risks/{risk_id}/measures"): lambda: MEASURE,
    ("PATCH", "/measures/{measure_id}"): lambda: {"description": "changed"},
    ("POST", "/measures/{measure_id}/withdraw"): lambda: {"reason": "r"},
    ("POST", "/risks/{risk_id}/tests"): lambda: TEST,
    ("PATCH", "/tests/{test_id}"): lambda: {"threshold": 0.1},
    ("POST", "/tests/{test_id}/withdraw"): lambda: {"reason": "r"},
    ("POST", "/tests/{test_id}/runs"): run_body,
    ("POST", "/versions/{version_id}/request-changes"): lambda: {"reason": "r"},
    ("POST", "/versions/{version_id}/approve"): lambda: {
        "fingerprint": "x", "overall_residual_judgement": "j", "overall_residual_acceptable": True,
        "next_review_date": "2999-01-01"},
}
GUARDED = sorted((role, *route) for role in ("writer", "approver") for route in ROUTES[role])


def url_of(path, draft, unknown=False):
    names = ("system", "version", "risk", "measure", "test")
    ids = {name: 999999 if unknown else getattr(draft, name) for name in names}
    return path.format(**{f"{name}_id": value for name, value in ids.items()})


def give(system, person, role, by="admin"):
    return call("POST", f"/systems/{system}/roles", by, {"account_id": account_id(person), "role": role})


def remove(system, person, by="admin"):
    return call("POST", f"/systems/{system}/roles/{account_id(person)}/remove", by)


def give_refused(system, person, role, status, code, by="admin"):
    body = {"account_id": account_id(person), "role": role}
    return refused(status, code, "POST", f"/systems/{system}/roles", by, body)


def roles_of(system):
    return {(holder["name"], holder["role"], holder["disabled"]) for holder in call("GET", f"/systems/{system}/roles",
                                                                                     "reader", roles=False)}


# --- Check 1: who may use which route ----------------------------------------------------

def app_routes(routes=app.routes):
    for route in routes:
        if hasattr(route, "path"):
            yield from ((method, route.path) for method in route.methods - {"HEAD"})
        else:  # an included router: sign-in's
            yield from app_routes(route.original_router.routes)


def test_every_route_is_in_exactly_one_list():
    """Red for a route in no list, or in two: a route added later must be placed."""
    served = set(app_routes())
    placed = {route: [name for name, listed in ROUTES.items() if route in listed] for route in served}

    assert {route: lists for route, lists in placed.items() if len(lists) != 1} == {}  # prints each and its lists
    assert set().union(*ROUTES.values()) - served == set()  # prints a listed route the service does not have


@pytest.mark.parametrize("role, method, path", GUARDED, ids=[f"{method} {path}" for _, method, path in GUARDED])
def test_a_route_refuses_everyone_without_its_role(role, method, path):
    """Red if the route is left unchecked, asks for the other role, or checks it before finding the record."""
    draft = complete_draft()  # alice is its writer
    other = "writer" if role == "approver" else "approver"
    assert give_role(draft.system, "otto", other) and give_role(draft.system, "remy", role)
    remove(draft.system, "remy")
    code, message = roles.NEEDED[role]
    holder = "alice" if role == "writer" else "bob"
    if role == "approver":
        assert give_role(draft.system, holder, "approver")

    for person in ("nora", "otto", "admin", "remy"):  # no role, the other role, an admin, removed a moment ago
        answer = refused(403, code, method, url_of(path, draft), person, BODIES[method, path](), roles=False)
        assert answer["message"] == message
    refused(404, "not_found", method, url_of(path, draft, unknown=True), "nora", BODIES[method, path](), roles=False)
    response = send(method, url_of(path, draft), holder, BODIES[method, path](), roles=False)
    assert response.status_code != 403, response.text  # the holder gets past the check


def test_reading_needs_no_role():
    """Red if a read asks for a role."""
    draft = approved_system()

    for url in ("/systems", f"/versions/{draft.version}", "/reviews/due", f"/systems/{draft.system}/events",
                f"/systems/{draft.system}/history/verify", f"/systems/{draft.system}/roles"):
        response = send("GET", url, "nora", roles=False)
        assert response.status_code == 200, f"GET {url}: {response.status_code} {response.text}"


def test_only_an_admin_records_a_system_or_gives_and_removes_roles():
    """Red if one of the three admin routes lets a writer or an approver through."""
    draft = complete_draft()
    assert give_role(draft.system, "bob", "approver")
    body = {"account_id": account_id("nora"), "role": "writer"}

    for person in ("alice", "bob"):
        refused(403, "admin_only", "POST", "/systems", person, {"name": "n", "intended_purpose": "p"})
        refused(403, "admin_only", "POST", f"/systems/{draft.system}/roles", person, body)
        refused(403, "admin_only", "POST", f"/systems/{draft.system}/roles/{account_id('alice')}/remove", person)


def test_on_an_approved_version_the_missing_role_is_named_before_the_state():
    """Red if the role is checked after the state."""
    draft = approved_system()

    refused(403, "writer_only", "PATCH", f"/versions/{draft.version}", "nora", {"misuse_note": "x"}, roles=False)
    refused(409, "not_draft", "PATCH", f"/versions/{draft.version}", "alice", {"misuse_note": "x"})


@pytest.mark.parametrize("url, body", [
    ("/systems/{system}/roles", {}),
    ("/systems/{system}/roles", {"account_id": 1, "role": "viewer"}),
    ("/systems/x/roles", {"account_id": 1, "role": "writer"}),
    ("/systems/{system}/roles/x/remove", None),
], ids=["missing-field", "viewer", "system-x", "account-x"])
def test_a_non_admin_is_refused_before_its_request_is_read(url, body):
    """Red if the role routes check their fields before the admin flag."""
    system, _ = new_system()

    refused(403, "admin_only", "POST", url.format(system=system), "alice", body)
    refused(422, "invalid_input", "POST", url.format(system=system), "admin", body)  # what an admin is told


@pytest.mark.parametrize("url", ["/systems", "/systems/1/roles"])
@pytest.mark.parametrize("sent, status, code", [(b'{"name": "\xff"}', 400, "http_error"), (b"{", 422, "invalid_input")],
                         ids=["not-utf-8", "malformed-json"])
def test_a_body_that_cannot_be_read_is_refused_before_anything_else(url, sent, status, code):
    """Red if an admin route reads who is asking before it reads the body, or does not publish the status."""
    response = client.request("POST", url, content=sent, headers={"Content-Type": "application/json"})

    assert (response.status_code, response.json()["code"]) == (status, code), response.text


# --- Check 2: never both -----------------------------------------------------------------

WROTE = "This person has written on this system, so they cannot be its approver."
DECIDED = "This person has approved or sent back a version of this system, so they cannot be its writer."


def test_a_writer_who_added_a_risk_cannot_become_its_approver():
    """Red if the "wrote on it" rule is dropped."""
    system, version = new_system()
    call("POST", f"/versions/{version}/risks", "alice", RISK)

    assert give_refused(system, "alice", "approver", 409, "wrote_on_system")["message"] == WROTE
    assert roles_of(system) == {("alice", "writer", False)}


def test_a_writer_who_wrote_nothing_can_become_its_approver_and_approve():
    """Red if a role given by mistake cannot be changed before it is used."""
    draft = complete_draft()
    give(draft.system, "mia", "writer")
    give(draft.system, "mia", "approver")
    submit(draft.version)

    approve(draft.version, "mia")

    assert read(draft.version)["approval"]["approved_by"] == account_id("mia")


def test_work_on_an_earlier_version_still_counts():
    """Red if the rule looks only at the current version's work."""
    draft = approved_system()
    give(draft.system, "walt", "writer")
    call("POST", f"/systems/{draft.system}/versions", "walt", {"reason": "incident"})

    give_refused(draft.system, "alice", "approver", 409, "wrote_on_system")  # alice wrote version 1 only


def test_a_removed_writer_who_wrote_cannot_become_its_approver():
    """Red if the rule forgets a removed writer's work."""
    system, version = new_system()
    call("POST", f"/versions/{version}/risks", "alice", RISK)
    remove(system, "alice")

    give_refused(system, "alice", "approver", 409, "wrote_on_system")


def test_the_admin_who_recorded_a_system_cannot_become_its_approver():
    """Red if recording a system stops counting as writing on it."""
    system = call("POST", "/systems", "admin", {"name": "n", "intended_purpose": "p"})["id"]

    give_refused(system, "admin", "approver", 409, "wrote_on_system", by="keeper")


@pytest.mark.parametrize("decide", ["send-back", "approve"])
def test_an_approver_who_decided_cannot_become_its_writer(decide):
    """Red if the "decided on it" rule is dropped."""
    draft = complete_draft()
    submit(draft.version)
    send_back(draft.version, "bob") if decide == "send-back" else approve(draft.version, "bob")

    assert give_refused(draft.system, "bob", "writer", 409, "decided_on_system")["message"] == DECIDED


def test_an_approver_who_decided_nothing_can_become_its_writer():
    """Red if the "decided on it" rule counts something that is not a decision."""
    draft = complete_draft()
    give(draft.system, "bob", "approver")

    answer = give(draft.system, "bob", "writer")

    assert {"account_id": account_id("bob"), "name": "bob", "role": "writer", "disabled": False} in answer


def test_nobody_gives_themselves_a_role_but_anyone_may_remove_their_own():
    """Red if an admin can give itself a role, or change the one another admin gave it."""
    system, _ = new_system()

    assert give_refused(system, "admin", "writer", 409, "own_role")["message"] == "You cannot give yourself a role."
    give(system, "admin", "writer", by="keeper")
    give_refused(system, "admin", "approver", 409, "own_role")
    give_refused(system, "admin", "writer", 409, "own_role")  # even the role it holds
    assert ("admin", "writer", False) not in {(h["name"], h["role"], h["disabled"]) for h in remove(system, "admin")}


def test_a_disabled_or_unknown_account_or_system_is_refused():
    """Red if a disabled account can be given a role, or an unknown one is not a 404."""
    system, _ = new_system()
    account("gone")
    call("POST", f"/accounts/{account_id('gone')}/disable", "admin")

    give_refused(system, "gone", "writer", 409, "account_disabled")
    unknown_account = refused(404, "not_found", "POST", f"/systems/{system}/roles", "admin",
                              {"account_id": 999999, "role": "writer"})
    unknown_system = refused(404, "not_found", "POST", "/systems/999999/roles", "admin",
                             {"account_id": account_id("alice"), "role": "writer"})
    assert (unknown_account["message"], unknown_system["message"]) == ("Unknown account.", "Unknown system.")
    refused(404, "not_found", "POST", f"/systems/{system}/roles/999999/remove", "admin")


def test_giving_a_held_role_or_removing_one_not_held_writes_nothing():
    """Red if either writes an event."""
    system, _ = new_system()
    before = len(events(system))

    assert give(system, "alice", "writer") == remove(system, "nora") == [
        {"account_id": account_id("alice"), "name": "alice", "role": "writer", "disabled": False}]
    assert len(events(system)) == before


def test_a_role_that_does_not_exist_is_a_422():
    """Red if the role field takes any text."""
    system, _ = new_system()

    give_refused(system, "nora", "viewer", 422, "invalid_input")


# --- Check 3: at once, and races ---------------------------------------------------------

def test_a_role_change_applies_to_the_next_request():
    """Red if the role is read from anywhere but the history as it is now."""
    system, version = new_system()
    remove(system, "alice")
    refused(403, "writer_only", "POST", f"/versions/{version}/risks", "alice", RISK, roles=False)
    give(system, "nick", "writer")

    assert send("POST", f"/versions/{version}/risks", "nick", RISK, roles=False).status_code == 201


@pytest.mark.parametrize("first", ["change", "write"])
def test_a_role_change_racing_a_write_lets_exactly_one_through(database, first):
    """Red if the role is read before the system lock, or a role changes without it."""
    system, version = new_system()  # alice is its writer and has written nothing
    requests = {
        "change": ("POST", f"/systems/{system}/roles", "admin",
                   {"account_id": account_id("alice"), "role": "approver"}),
        "write": ("POST", f"/versions/{version}/risks", "alice", RISK),
    }

    order = ["change", "write"] if first == "change" else ["write", "change"]

    responses = race(database, *(requests[name] for name in order))

    assert outcomes(responses) == {
        "change": [(200, None), (403, "writer_only")],
        "write": [(201, None), (409, "wrote_on_system")],
    }[first]
    assert verify(system)["ok"] is True, verify(system)


@pytest.mark.parametrize("first", ["remove", "approve"])
def test_a_removal_racing_an_approval_lets_one_order_through(database, first):
    """Red if the role is read before the system lock, or removed without it."""
    draft = complete_draft()
    submit(draft.version)
    assert give_role(draft.system, "bob", "approver")
    requests = {
        "remove": ("POST", f"/systems/{draft.system}/roles/{account_id('bob')}/remove", "admin"),
        "approve": ("POST", f"/versions/{draft.version}/approve", "bob", approval(draft.version)),
    }

    order = ["remove", "approve"] if first == "remove" else ["approve", "remove"]

    responses = race(database, *(requests[name] for name in order))

    assert outcomes(responses) == {
        "remove": [(200, None), (403, "approver_only")],
        "approve": [(200, None), (200, None)],
    }[first]
    assert verify(draft.system)["ok"] is True, verify(draft.system)


# --- Check 4: the history and the list ---------------------------------------------------

def test_each_role_change_is_one_event_of_the_system_with_the_role_before_and_after():
    """Red if previous_role is left out, or a role event is tied to a version."""
    system, _ = new_system()
    seen = len(events(system))
    rita = account_id("rita")

    give(system, "rita", "writer")
    give(system, "rita", "approver")
    remove(system, "rita")

    admin = account_id("admin")
    assert [(e["action"], e["actor"], e["actor_name"], e["version_id"], e["data"]) for e in events(system)[seen:]] == [
        ("role_given", admin, "admin", None,
         {"account": rita, "name": "rita", "role": "writer", "previous_role": None}),
        ("role_given", admin, "admin", None,
         {"account": rita, "name": "rita", "role": "approver", "previous_role": "writer"}),
        ("role_removed", admin, "admin", None, {"account": rita, "name": "rita", "role": "approver"}),
    ]
    assert verify(system)["ok"] is True, verify(system)


def test_a_role_event_changed_in_the_database_does_not_match_its_hash(database):
    """Red if a role event's data is left out of the chain."""
    system, _ = new_system()
    event = events(system)[-1]["id"]  # alice given writer

    with psycopg.connect(database) as connection:
        connection.execute("ALTER TABLE events DISABLE TRIGGER USER")
        connection.execute("""UPDATE events SET data = '{"account": 1, "name": "x", "role": "approver",
                              "previous_role": null}' WHERE id = %s""", [event])

    assert verify(system) == {"ok": False, "problem": f"Event {event} does not match its hash."}


def test_an_admin_who_only_gave_roles_can_become_an_approver_and_approve():
    """Red if giving a role counts as work on the system."""
    draft = complete_draft()
    give(draft.system, "nora", "writer")  # the admin's only act on this system
    give(draft.system, "admin", "approver", by="keeper")
    submit(draft.version)

    approve(draft.version, "admin")

    assert read(draft.version)["approval"]["approved_by"] == account_id("admin")


def test_the_list_names_each_holder_now_with_a_disabled_one_marked():
    """Red if a disabled holder is dropped or not marked, or a removed one stays."""
    system, _ = new_system()
    give(system, "dora", "approver")
    give(system, "rex", "writer")
    call("POST", f"/accounts/{account_id('dora')}/disable", "admin")
    remove(system, "rex")

    assert call("GET", f"/systems/{system}/roles", "nora", roles=False) == [
        {"account_id": account_id("alice"), "name": "alice", "role": "writer", "disabled": False},
        {"account_id": account_id("dora"), "name": "dora", "role": "approver", "disabled": True},
    ]


# --- Check 5: the history check, against roles forged in the database ----------------------

def in_review():
    draft = complete_draft()
    submit(draft.version)
    return draft


def test_an_approval_by_someone_who_never_held_the_role_is_reported(database):
    """Red if the history check skips the approver's role."""
    draft = in_review()
    approve_by_sql(database, draft.version, actor="nemo", give=False)

    assert verify(draft.system) == {"ok": False, "problem": NOT_HELD}


def test_an_approval_after_the_role_was_removed_is_reported(database):
    """Red if the role is not followed through its removal."""
    draft = in_review()
    give(draft.system, "nemo", "approver")
    remove(draft.system, "nemo")
    approve_by_sql(database, draft.version, actor="nemo", give=False)

    assert verify(draft.system) == {"ok": False, "problem": NOT_HELD}


def test_an_approval_before_the_role_was_given_is_reported(database):
    """Red if the role is taken from the roles now instead of at the approval."""
    draft = in_review()
    approve_by_sql(database, draft.version, actor="nemo", give=False)
    give(draft.system, "nemo", "approver")

    assert verify(draft.system) == {"ok": False, "problem": NOT_HELD}


def approver_to_a_writer(database, draft):
    return forge_role(database, draft.system, "alice", "approver", previous_role="writer")


def writer_to_a_decider(database, draft):
    send_back(draft.version, "bob")
    return forge_role(database, draft.system, "bob", "writer", previous_role="approver")


def given_to_oneself(database, draft):
    return forge_role(database, draft.system, "nina", "approver", by="nina")


def wrong_previous_role(database, draft):
    return forge_role(database, draft.system, "nina", "approver", previous_role="writer")


def removal_not_held(database, draft):
    return forge_role(database, draft.system, "nina", "approver", action="role_removed")


def unknown_role(database, draft):
    return forge_role(database, draft.system, "nina", "viewer")


@pytest.mark.parametrize("forged", [approver_to_a_writer, writer_to_a_decider, given_to_oneself,
                                    wrong_previous_role, removal_not_held, unknown_role],
                         ids=["approver-to-a-writer", "writer-to-a-decider", "given-to-oneself",
                              "wrong-previous-role", "removal-not-held", "role-viewer"])
def test_a_role_event_that_could_not_have_been_written_is_reported(database, forged):
    """Red if the replay skips that rule for role events."""
    draft = in_review()

    event = forged(database, draft)

    assert verify(draft.system) == impossible(event)


def test_a_role_given_used_and_removed_after_the_approval_verifies():
    """Red if the history check reads the roles now instead of at the approval."""
    draft = approved_system()  # bob approves
    remove(draft.system, "bob")

    assert verify(draft.system)["ok"] is True, verify(draft.system)


def test_a_writer_changed_to_approver_before_writing_then_approving_verifies():
    """Red if the change from writer to approver is reported though nothing was written."""
    draft = complete_draft()
    give(draft.system, "mia", "writer")
    give(draft.system, "mia", "approver")
    submit(draft.version)
    approve(draft.version, "mia")

    assert verify(draft.system)["ok"] is True, verify(draft.system)


def test_two_versions_approved_by_two_approvers_verify():
    """Red if a second approver, or the superseding, faults the history."""
    first, second = two_approved_versions()  # bob, then carol

    assert verify(first.system)["ok"] is True, verify(first.system)
    assert [h["name"] for h in call("GET", f"/systems/{first.system}/roles", "nora", roles=False)] == [
        "alice", "bob", "carol"]


# --- Check 6: the second guard -----------------------------------------------------------

def test_an_approver_role_forged_for_the_writer_still_meets_the_worked_on_rule(database):
    """Red if approve stops refusing someone who worked on the version."""
    draft = in_review()
    event = forge_role(database, draft.system, "alice", "approver", previous_role="writer")

    refused(403, "approver_conflict", "POST", f"/versions/{draft.version}/approve", "alice", approval(draft.version))

    assert read(draft.version)["state"] == "in_review"
    assert verify(draft.system) == impossible(event)
