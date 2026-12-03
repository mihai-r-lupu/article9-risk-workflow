"""What a risk team does, spelled as HTTP requests.

A test says who is asking by a name. `account` makes the account of that name the first time:
the first-admin command, an admin creating it, the setup code, a password and a real sign-in.
"""

import contextlib
import hashlib
import io
import json
import re
from collections import namedtuple
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from itertools import count

import argon2
import psycopg
from fastapi.testclient import TestClient
from psycopg.rows import dict_row

from app import first_admin, history
from app.main import app

client = TestClient(app)
SPEC = app.openapi()
PASSWORD = "a passphrase only the tests use"
ACCOUNTS = {}  # name -> {"id", "email", "token"}, emptied for each test
SECRETS = {"passwords": set(), "issued": set()}  # sent and handed out during the test


# --- Every response the suite receives is held against what /docs publishes ----------------

def published(response):
    """Red if a route answers with a status, or a refusal body, that /docs does not show."""
    request = response.request
    for path, operations in SPEC["paths"].items():
        if re.fullmatch(re.sub(r"\{[^}]+\}", "[^/]+", path), request.url.path):
            break
    else:
        return  # not a route of the service
    operation = operations.get(request.method.lower())
    if operation is None:
        return
    where = f"{request.method} {path} answered {response.status_code}"
    shown = operation["responses"].get(str(response.status_code))
    assert shown is not None, f"{where}, which /docs does not list: {sorted(operation['responses'])}"
    if response.status_code >= 400:
        response.read()
        schema = resolve(shown["content"]["application/json"]["schema"])
        assert {"code", "message"} <= set(schema.get("required", [])), f"{where}: /docs shows {schema}"
        assert fits(response.json(), schema), f"{where} with {response.text}, /docs shows {schema}"


def resolve(schema):
    name = schema.get("$ref", "").rsplit("/", 1)[-1]
    return SPEC["components"]["schemas"][name] if name else schema


def fits(value, schema) -> bool:
    """Whether a body has the published shape: its keys, and the kind of each value."""
    schema = resolve(schema)
    if "anyOf" in schema:
        return any(fits(value, option) for option in schema["anyOf"])
    kind = schema.get("type")
    if kind == "object":
        properties = schema["properties"]
        return (isinstance(value, dict) and set(schema.get("required", [])) <= set(value) <= set(properties)
                and all(fits(item, properties[name]) for name, item in value.items()))
    if kind == "array":
        return isinstance(value, list) and all(fits(item, schema["items"]) for item in value)
    return isinstance(value, {"string": str, "integer": int, "null": type(None)}[kind])


# --- Every approval any test makes through the service is then checked ---------------------

def signed_off_verifies(response):
    """A scan of the whole run: red if the history check faults an approval the service made."""
    if response.request.url.path.endswith("/approve") and response.status_code == 200:
        response.read()
        approver = {"Authorization": response.request.headers["Authorization"]}
        answer = client.get(f"/systems/{response.json()['system_id']}/history/verify", headers=approver).json()
        assert answer.get("ok") is True, f"after an approval by the service, the history check says {answer}"


# --- No answer carries a secret, except the one that hands it out -------------------------

def keeps_secrets(response):
    """A scan of the whole run: no password, no hash, and a token or code only where it is issued."""
    response.read()
    request, text = response.request, response.text
    try:
        sent = json.loads(request.read())
        SECRETS["passwords"].update(
            value for key, value in sent.items()
            if key in ("password", "current_password", "new_password") and len(value) >= 12)
    except (ValueError, AttributeError, TypeError):
        pass  # no body, or one that is not an object of texts
    handed_out = None
    if request.method == "POST" and response.is_success and response.content:
        body = response.json()
        handed_out = body.get("token") or body.get("setup_code")
    where = f"{request.method} {request.url.path} answered {response.status_code}"
    assert "$argon2" not in text, f"{where} with a password hash"
    assert not any(password in text for password in SECRETS["passwords"]), f"{where} with a password"
    for secret in SECRETS["issued"] | ({handed_out} - {None}):
        assert hashlib.sha256(secret.encode()).hexdigest() not in text, f"{where} with a stored digest"
        assert secret == handed_out or secret not in text, f"{where} with a token or code it did not issue"
    if handed_out:
        SECRETS["issued"].add(handed_out)


client.event_hooks = {"response": [published, signed_off_verifies, keeps_secrets]}


def client_at(address):
    """A second client whose connection comes from another address."""
    other = TestClient(app, client=(address, 50000))
    other.event_hooks = client.event_hooks
    return other


# --- Accounts ----------------------------------------------------------------------------

def forget():
    ACCOUNTS.clear()
    for kept in SECRETS.values():
        kept.clear()


def command(*arguments):
    """Run the first-admin command in this process: its exit code and what it printed."""
    said = io.StringIO()
    with contextlib.redirect_stdout(said):
        code = first_admin.main(list(arguments))
    return code, said.getvalue()


def code_in(output):
    return output.split()[-1]


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


def sign_in(email, password=PASSWORD, via=client, headers=None):
    return via.post("/sign-in", json={"email": email, "password": password}, headers=headers or {})


def token_of(email, password=PASSWORD):
    response = sign_in(email, password)
    assert response.status_code == 200, f"sign-in of {email}: {response.status_code} {response.text}"
    return response.json()["token"]


def set_up(email, code, password=PASSWORD):
    return client.post("/accounts/setup", json={"email": email, "setup_code": code, "password": password})


def ready(email, code, account_id=None):
    """Choose the password with the setup code, and sign in."""
    response = set_up(email, code)
    assert response.status_code == 204, f"setup of {email}: {response.status_code} {response.text}"
    token = token_of(email)
    account_id = account_id or client.get("/me", headers=bearer(token)).json()["id"]
    return {"id": account_id, "email": email, "token": token}


def create_account(name, email=None, admin=False):
    """As the admin: a new account with no password yet. The answer holds its setup code."""
    body = {"email": email or f"{name}@example.com", "name": name, "admin": admin}
    return call("POST", "/accounts", "admin", body)


def account(name="alice"):
    """The account the tests call by this name, made and signed in on first use."""
    if not ACCOUNTS:
        said = command("--company", "Acme", "--email", "admin@example.com", "--name", "admin")[1]
        ACCOUNTS["admin"] = ready("admin@example.com", code_in(said))
    if name not in ACCOUNTS:
        created = create_account(name)
        ACCOUNTS[name] = ready(created["email"], created["setup_code"], created["id"])
    return ACCOUNTS[name]


def account_id(name):
    return account(name)["id"]


def named(key, name, admin=False):
    """An account the tests call `key` whose name is `name`, so that two can share a name."""
    account("admin")
    created = create_account(name, f"{key}@example.com", admin)
    ACCOUNTS[key] = ready(created["email"], created["setup_code"], created["id"])
    return ACCOUNTS[key]


def counted_checks(monkeypatch):
    """The list grows by the stored hash each time a password is checked against one."""
    checked, real = [], argon2.PasswordHasher.verify

    def counted(self, stored, password):
        checked.append(stored)
        return real(self, stored, password)

    monkeypatch.setattr(argon2.PasswordHasher, "verify", counted)
    return checked


def rows(database, query, *params):
    with psycopg.connect(database) as connection:
        return connection.execute(query, params).fetchall()



NOTES = {
    "misuse_note": "Recruiters may treat the ranking as a decision.",
    "interaction_note": "Logging for Article 12 adds personal data to protect under Article 10.",
    "deployer_note": "Recruiters get half a day of training and see the ranking inside their own tool.",
    "vulnerable_note": "No applicants under 18; disabled applicants may be ranked low.",
}
RISK = {
    "hazard": "Qualified applicants are ranked low",
    "affects": "fundamental_rights",
    "source": "intended_use",
    "severity": 4,
    "likelihood": 3,
    "residual_severity": 2,
    "residual_likelihood": 2,
    "residual_acceptable": True,
    "rationale": "A person reviews every rejected application.",
}
MEASURE = {"kind": "design", "description": "Remove proxy features", "status": "implemented",
           "requirements": [10]}
TEST = {"metric": "selection rate ratio", "comparator": ">=", "threshold": 0.8}
REPORTS = count(1)


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def shifted(timestamp: str, **delta) -> str:
    return (datetime.fromisoformat(timestamp) + timedelta(**delta)).isoformat()


def tomorrow() -> str:
    return (datetime.now(timezone.utc).date() + timedelta(days=1)).isoformat()


# --- Requests ----------------------------------------------------------------------------

def send(method, url, actor=None, body=None, headers=None, via=client, **options):
    signed = {} if actor is None else bearer(account(actor)["token"])
    return via.request(method, url, json=body, headers={**signed, **(headers or {})}, **options)


def call(method, url, actor=None, body=None):
    """A request that must succeed."""
    response = send(method, url, actor, body)
    assert response.is_success, f"{method} {url} as {actor}: {response.status_code} {response.text}"
    return response.json()


def refused(status, code, method, url, actor=None, body=None):
    """A request that must be refused with exactly this status and code."""
    response = send(method, url, actor, body)
    assert (response.status_code, response.json().get("code")) == (status, code), (
        f"{method} {url} as {actor}: expected {status} {code}, got {response.status_code} {response.text}"
    )
    return response.json()


def run_body(run_at=None, value=0.9):
    return {"value": value, "run_at": run_at or now(), "evidence": new_evidence()}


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


# --- Steps of an assessment --------------------------------------------------------------

def new_system(actor="alice"):
    body = {"name": "CV ranking", "intended_purpose": "Rank job applications"}
    created = call("POST", "/systems", actor, body)
    return created["id"], created["version"]["id"]


def add_risk(version, actor="alice", **changes):
    return call("POST", f"/versions/{version}/risks", actor, {**RISK, **changes})["id"]


def add_measure(risk, actor="alice", **changes):
    return call("POST", f"/risks/{risk}/measures", actor, {**MEASURE, **changes})["id"]


def add_test(risk, actor="alice", **changes):
    return call("POST", f"/risks/{risk}/tests", actor, {**TEST, **changes})["id"]


def new_evidence() -> str:
    """A reference of its own for each run, so that no result looks repeated by accident."""
    return f"evaluation report {next(REPORTS)}"


def add_run(test, actor="alice", value=0.9, run_at=None, evidence=None):
    body = {"value": value, "run_at": run_at or now(), "evidence": evidence or new_evidence()}
    return call("POST", f"/tests/{test}/runs", actor, body)


@dataclass
class Draft:
    system: int
    version: int
    risk: int
    measure: int | None
    test: int | None


def complete_draft(actor="alice", measure=True, test=True) -> Draft:
    """A draft with no gap, unless a measure or the test is left out."""
    system, version = new_system(actor)
    call("PATCH", f"/versions/{version}", actor, NOTES)
    risk = add_risk(version, actor)
    measure_id = add_measure(risk, actor) if measure else None
    test_id = add_test(risk, actor) if test else None
    if test_id:
        add_run(test_id, actor)
    return Draft(system, version, risk, measure_id, test_id)


def read(version):
    return call("GET", f"/versions/{version}", "alice")  # reading is not work on a version


def record(version, kind, record_id):
    """One risk, measure or test as a read of the version returns it."""
    risks = read(version)["content"]["risks"]
    records = {"risk": risks, "measure": [m for r in risks for m in r["measures"]],
               "test": [t for r in risks for t in r["tests"]]}[kind]
    return next(item for item in records if item["id"] == record_id)


def gaps(version):
    return [(g["code"], g["paragraph"], g["record"]["type"], g["record"]["id"]) for g in read(version)["gaps"]]


def gap_codes(version):
    return sorted(g["code"] for g in read(version)["gaps"])


def submit(version, actor="alice"):
    return call("POST", f"/versions/{version}/submit", actor)


def send_back(version, actor="bob"):
    return call("POST", f"/versions/{version}/request-changes", actor, {"reason": "Explain the rationale."})


def approval(version, **changes):
    """The body of an approval, quoting what a read returns now."""
    return {
        "fingerprint": read(version)["fingerprint"],
        "overall_residual_judgement": "Acceptable with the listed measures.",
        "overall_residual_acceptable": True,
        "next_review_date": tomorrow(),
        **changes,
    }


def accepted(*items, reason="Read and accepted."):
    """The accepted_set_aside of an approval, spelled out item by item as (kind, id)."""
    return [{"kind": kind, "id": record_id, "reason": reason} for kind, record_id in items]


def approve(version, actor="bob", **changes):
    return call("POST", f"/versions/{version}/approve", actor, approval(version, **changes))


def set_aside(version):
    return [(item["kind"], item["id"]) for item in read(version)["set_aside"]]


def approved_system() -> Draft:
    draft = complete_draft()
    submit(draft.version)
    approve(draft.version)
    return draft


def reopen(system, actor="alice", reason="scheduled_review"):
    return call("POST", f"/systems/{system}/versions", actor, {"reason": reason})


def run_all_tests(version, actor="alice"):
    for risk in read(version)["content"]["risks"]:
        for test in risk["tests"]:
            add_run(test["id"], actor)


def two_approved_versions():
    first = approved_system()
    second = reopen(first.system)["id"]
    run_all_tests(second)
    submit(second)
    approve(second, "carol")
    return first, second


def verify(system):
    return call("GET", f"/systems/{system}/history/verify", "alice")


def events(system):
    return call("GET", f"/systems/{system}/events", "alice")


# --- What someone who can write to the database does ---------------------------------------

def sql(database, statement, *params):
    """What someone who can write to the database does. The statement must change one row."""
    with psycopg.connect(database) as connection:
        assert connection.execute(statement, params).rowcount == 1, statement


Who = namedtuple("Who", "id name")  # what the history takes from an account


def forge(database, version_id, action, data, system_id=None, actor="mallory"):
    """Append an event the way the service would chain it, with the event triggers left on."""
    who = Who(account_id(actor), actor)
    with psycopg.connect(database, row_factory=dict_row) as connection:
        cursor = connection.cursor()
        version = cursor.execute("SELECT * FROM versions WHERE id = %s", [version_id]).fetchone()
        version["system_id"] = system_id or version["system_id"]
        history.record(cursor, version, who, action, data)
        return cursor.execute("SELECT max(id) AS id FROM events").fetchone()["id"]


def broken(problem):
    return {"ok": False, "problem": problem}


def impossible(event_id):
    return broken(f"Event {event_id} could not have happened at that point.")
