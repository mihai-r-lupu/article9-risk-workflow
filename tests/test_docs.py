"""Corrections check 12: /docs shows what the service really answers.

`helpers.published` holds every response any test receives against the published schema. The
tests here make each route refuse in each of its everyday ways, so that scan has them all.
"""

import pytest

from helpers import SPEC, WRITES, Draft, client, refused, tomorrow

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


def changing_operations():
    return {(method.upper(), path): operation for path, operations in SPEC["paths"].items()
            for method, operation in operations.items() if method != "get"}


def test_the_table_below_reaches_every_changing_route():
    """Red if a route is added or renamed without being put into CHANGES."""
    assert len(CHANGES) == len(changing_operations())


@pytest.mark.parametrize("change", CHANGES)
def test_a_change_without_a_name_is_a_published_401(change):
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
    refused(422, "invalid_input", "POST", "/systems", "alice", {})


@pytest.mark.parametrize("change", [name for name in CHANGES if CHANGES[name](NOWHERE)[2] is not None])
def test_an_unreadable_body_is_a_published_400(change):
    """Red if the 400 is not listed for a route that takes a body."""
    method, url, _ = CHANGES[change](NOWHERE)
    headers = {"X-Actor": "alice", "Content-Type": "application/json"}

    response = client.request(method, url, content=b'{"reason": "\xff"}', headers=headers)

    assert (response.status_code, response.json()["code"]) == (400, "http_error"), response.text


@pytest.mark.parametrize("url", ["/versions/{}", "/systems/{}/events", "/systems/{}/history/verify"])
def test_reading_something_unknown_is_a_published_404_or_422(url):
    """Red if either status is not listed for the route."""
    refused(404, "not_found", "GET", url.format(999999))
    refused(422, "invalid_input", "GET", url.format("x"))


def keys_of(schema):
    if isinstance(schema, dict):
        return set(schema.get("properties", {})) | {key for item in schema.values() for key in keys_of(item)}
    return {key for item in schema for key in keys_of(item)} if isinstance(schema, list) else set()


def test_fastapis_detail_shape_is_nowhere_in_the_docs():
    """Red if a route with input stops declaring its 422: FastAPI then publishes `detail`."""
    assert "detail" not in keys_of(SPEC)


def test_every_changing_operation_requires_x_actor():
    """Red if the header gets a default again."""
    found = {operation: [(p["in"], p["required"]) for p in body.get("parameters", []) if p["name"] == "X-Actor"]
             for operation, body in changing_operations().items()}

    assert found == {operation: [("header", True)] for operation in changing_operations()}
