"""Corrections check 12: /docs shows what the service really answers.

`helpers.published` holds every response any test receives against the published schema. The
tests here make each route refuse in each of its everyday ways, so that scan has them all.
"""

import pytest

from helpers import (PASSWORD, SPEC, WRITES, Draft, account, account_id, bearer, client,
                     create_account, refused, send, set_up, sign_in, tomorrow)

NOWHERE = Draft(999999, 999999, 999999, 999999, 999999)
CHANGES = {
    **WRITES,
    "create-system": lambda d: ("POST", "/systems", {"name": "n", "intended_purpose": "p"}),
    "reopen": lambda d: ("POST", f"/systems/{d.system}/versions", {"reason": "incident"}),
    "submit": lambda d: ("POST", f"/versions/{d.version}/submit", None),
    "request-changes": lambda d: ("POST", f"/versions/{d.version}/request-changes", {"reason": "r"}),
    "approve": lambda d: ("POST", f"/versions/{d.version}/approve", {
        "fingerprint": "x", "overall_residual_judgement": "j", "overall_residual_acceptable": True,
        "next_review_date": tomorrow()}),
}


def operations():
    return {(method.upper(), path): operation for path, found in SPEC["paths"].items()
            for method, operation in found.items()}


@pytest.mark.parametrize("change", CHANGES)
def test_a_change_without_a_token_is_a_published_401(change):
    """Red if the 401 is not listed, or a missing header becomes a 422."""
    method, url, body = CHANGES[change](NOWHERE)

    refused(401, "unauthenticated", method, url, None, body)


@pytest.mark.parametrize("change", [name for name in CHANGES if name != "create-system"])
def test_a_change_of_something_unknown_is_a_published_404_or_422(change):
    """Red if either status is not listed for the route."""
    method, url, body = CHANGES[change](NOWHERE)

    refused(404, "not_found", method, url, "alice", body)
    refused(422, "invalid_input", method, url.replace("999999", "x"), "alice", body)


def test_an_incomplete_new_system_is_a_published_422():
    """Red if the 422 is not listed for the route."""
    refused(422, "invalid_input", "POST", "/systems", "admin", {})  # only an admin gets past 403 to it


WITH_A_BODY = {
    **{name: change(NOWHERE)[:2] for name, change in CHANGES.items() if change(NOWHERE)[2] is not None},
    "sign-in": ("POST", "/sign-in"),
    "setup": ("POST", "/accounts/setup"),
    "change-password": ("POST", "/me/password"),
    "create-account": ("POST", "/accounts"),
}


@pytest.mark.parametrize("change", WITH_A_BODY)
def test_an_unreadable_body_is_a_published_400(change):
    """Red if the 400 is not listed for a route that takes a body."""
    method, url = WITH_A_BODY[change]
    headers = {**bearer(account()["token"]), "Content-Type": "application/json"}

    response = client.request(method, url, content=b'{"reason": "\xff"}', headers=headers)

    assert (response.status_code, response.json()["code"]) == (400, "http_error"), response.text


@pytest.mark.parametrize("url", ["/versions/{}", "/systems/{}/events", "/systems/{}/history/verify"])
def test_reading_something_unknown_is_a_published_404_or_422(url):
    """Red if either status is not listed for the route."""
    refused(404, "not_found", "GET", url.format(999999), "reader")
    refused(422, "invalid_input", "GET", url.format("x"), "reader")


@pytest.mark.parametrize("method, url, body", [
    ("POST", "/sign-in", {}),
    ("POST", "/accounts/setup", {}),
    ("POST", "/me/password", {}),
    ("POST", "/accounts", {}),
    ("POST", "/accounts/x/setup-code", None),
    ("POST", "/accounts/x/disable", None),
], ids=["sign-in", "setup", "change-password", "create-account", "setup-code", "disable"])
def test_an_unusable_account_request_is_a_published_422(method, url, body):
    """Red if the 422 is not listed for the route."""
    refused(422, "invalid_input", method, url, "admin" if account() else None, body)


def test_the_account_refusals_are_published():
    """Red if a status one of the account routes answers is not listed: each is made to happen once."""
    waiting = create_account("waiting") if account("admin") else None
    done = account("done")["id"]

    refused(401, "sign_in_failed", "POST", "/sign-in", None, {"email": "nobody@example.com", "password": "x"})
    assert sign_in("done@example.com").status_code == 200
    assert set_up(waiting["email"], "wrong").json()["code"] == "setup_failed"
    refused(403, "admin_only", "POST", "/accounts", "done", {"email": "a@example.com", "name": "a", "admin": False})
    refused(403, "admin_only", "POST", f"/accounts/{done}/setup-code", "done")
    refused(403, "admin_only", "POST", f"/accounts/{done}/disable", "done")
    refused(409, "email_taken", "POST", "/accounts", "admin",
            {"email": "done@example.com", "name": "a", "admin": False})
    refused(404, "not_found", "POST", "/accounts/999999/setup-code", "admin")
    refused(404, "not_found", "POST", "/accounts/999999/disable", "admin")
    refused(409, "password_already_set", "POST", f"/accounts/{done}/setup-code", "admin")
    refused(409, "own_account", "POST", f"/accounts/{account_id('admin')}/disable", "admin")
    refused(403, "wrong_password", "POST", "/me/password", "done",
            {"current_password": "not it", "new_password": PASSWORD})
    assert send("POST", "/sign-out", "done").status_code == 204


def keys_of(schema):
    if isinstance(schema, dict):
        return set(schema.get("properties", {})) | {key for item in schema.values() for key in keys_of(item)}
    return {key for item in schema for key in keys_of(item)} if isinstance(schema, list) else set()


def test_fastapis_detail_shape_is_nowhere_in_the_docs():
    """Red if a route with input stops declaring its 422: FastAPI then publishes `detail`."""
    assert "detail" not in keys_of(SPEC)


def test_every_operation_but_the_two_open_ones_shows_the_bearer_scheme():
    """Red if /docs shows no scheme, shows one for sign-in or setup, or shows anything but the
    monitoring key on the two sending routes."""
    assert SPEC["components"]["securitySchemes"] == {"HTTPBearer": {"type": "http", "scheme": "bearer"},
                                                     "MonitoringKey": {"type": "http", "scheme": "bearer"}}
    shown = {operation: body.get("security", []) for operation, body in operations().items()}
    sending = {("POST", "/monitoring/results"), ("POST", "/monitoring/incidents")}

    assert shown == {
        operation: [] if operation in {("POST", "/sign-in"), ("POST", "/accounts/setup")}
        else [{"MonitoringKey": []}] if operation in sending else [{"HTTPBearer": []}]
        for operation in shown
    }
