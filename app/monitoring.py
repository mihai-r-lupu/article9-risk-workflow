"""The monitoring address: a tool sends test results and incidents for one AI system with a key
of its own. A key is not an account: it holds no role, never counts as having worked on a
version, and nothing it does is recorded under an account.
"""

from dataclasses import dataclass
from datetime import timedelta
from typing import Annotated

from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from psycopg.types.json import Json

from . import accounts, content, db, history, models, shared
from .models import Refused, not_found, refusals
from .sign_in import Actor, Admin

router = APIRouter()
scheme = HTTPBearer(scheme_name="MonitoringKey", auto_error=False)
SHOWN = ("id", "system_id", "name", "created_by", "created_at", "expires_at", "revoked_by", "revoked_at")
# A test named by its id in any version of the system, then its copy in each later version.
CHAIN = (
    "WITH RECURSIVE chain AS ("
    " SELECT t.*, r.version_id FROM tests t JOIN risks r ON r.id = t.risk_id"
    " JOIN versions v ON v.id = r.version_id WHERE t.id = %s AND v.system_id = %s"
    " UNION ALL SELECT t.*, r.version_id FROM chain c JOIN tests t ON t.copied_from_id = c.id"
    " JOIN risks r ON r.id = t.risk_id)"
    " SELECT chain.*, v.number FROM chain JOIN versions v ON v.id = chain.version_id ORDER BY v.number"
)
ID_REUSED = ("This id was already sent with other contents. "
             "The first one stands, and this attempt is kept in the history.")


@dataclass(frozen=True)
class Key:
    """A monitoring tool. It has no account id, so nothing it does can be recorded under one."""

    key_id: int
    system_id: int
    name: str
    company_id: int


def sending_key(sent: Annotated[HTTPAuthorizationCredentials | None, Depends(scheme)]) -> Key:
    """The one place a key is read, on the two sending routes: a live key, or 401 first."""
    if sent:
        with db.transaction() as cursor:
            key = db.one(cursor, "SELECT * FROM monitoring_key(%s, %s)", accounts.digest(sent.credentials), db.now())
        if key:
            return Key(**key)
    raise Refused(401, "invalid_key", "Send a live monitoring key.", headers={"WWW-Authenticate": "Bearer"})


Sender = Annotated[Key, Depends(sending_key)]


# --- Keys --------------------------------------------------------------------------------

def shown(key) -> dict:
    """A key as an answer carries it: never the key or its hash."""
    return content.plain({name: key[name] for name in SHOWN})


@router.post("/systems/{system_id}/monitoring-keys", status_code=201, responses=refusals(400, 403, 404, 422))
def create_key(system_id: int, body: models.NewKey, admin: Admin):
    with db.transaction(admin.company_id) as cursor:
        shared.require_system(cursor, system_id)
        key, now = accounts.new_token(), db.now()
        row = db.insert(cursor, "monitoring_keys", company_id=admin.company_id, system_id=system_id, name=body.name,
                        digest=accounts.digest(key), created_by=admin.id, created_at=now,
                        expires_at=now + timedelta(days=body.days))
        return {**shown(row), "key": key}


@router.get("/systems/{system_id}/monitoring-keys", responses=refusals(404, 422))
def list_keys(system_id: int, actor: Actor):
    with db.transaction(actor.company_id, snapshot=True) as cursor:
        shared.require_system(cursor, system_id)
        found = db.many(cursor, "SELECT * FROM monitoring_keys WHERE system_id = %s ORDER BY id", system_id)
        return [shown(key) for key in found]


@router.post("/monitoring-keys/{key_id}/revoke", responses=refusals(403, 404, 409, 422))
def revoke_key(key_id: int, admin: Admin):
    with db.transaction(admin.company_id) as cursor:
        key = db.one(cursor, "SELECT * FROM monitoring_keys WHERE id = %s FOR UPDATE", key_id)
        if not key:
            raise not_found("key")
        if key["revoked_at"]:
            raise Refused(409, "key_revoked", "This key is already revoked.")
        return shown(db.update(cursor, "monitoring_keys", key_id, revoked_by=admin.id, revoked_at=db.now()))


# --- Sending -----------------------------------------------------------------------------

def standing(cursor, system_id):
    """The version a send acts on (the open one, else the approved one), and the approved one."""
    versions = db.many(cursor, "SELECT * FROM versions WHERE system_id = %s AND state <> 'superseded'", system_id)
    approved = next((version for version in versions if version["state"] == "approved"), None)
    return next((version for version in versions if version["state"] != "approved"), approved), approved


def member(cursor, system_id, test_id, version):
    """The test named, or its copy, in this version."""
    chain = db.many(cursor, CHAIN, test_id, system_id)
    if not chain:
        raise not_found("test")
    test = chain[-1]  # the chain ends here, or where the test or its risk was withdrawn
    if test["version_id"] == version["id"]:
        if not shared.withdrawn(test, db.one(cursor, "SELECT * FROM risks WHERE id = %s", test["risk_id"])):
            return test
    raise Refused(409, "test_withdrawn",
                  f"This test, or its risk, was withdrawn in version {test['number']}, so it takes no results.")


def into_draft(cursor, key, version, reason, what):
    """Where a send goes to change content: a new version for `reason` when the newest is
    approved, the draft, or the version in review sent back to draft first."""
    if version["state"] == "approved":
        return shared.open_version(cursor, key.system_id, reason, key), "opened_version"
    if version["state"] == "in_review":
        return shared.send_back(cursor, version, key, f"New {what} from {key.name}."), "sent_back_and_added"
    return version, "added"


def on(version):
    return {"id": version["id"], "number": version["number"]}


def send(key, kind, sent_id, contents, take):
    """Under the system lock: an id sent before is answered as the first time, or refused if its
    contents differ, keeping the attempt. Otherwise `take` decides, and its answer is kept with
    the id; a refusal `take` raises changes nothing and leaves the id unused."""
    with db.transaction(key.company_id) as cursor:
        shared.lock_system(cursor, key.system_id)
        first = db.one(cursor, "SELECT * FROM monitoring_sends WHERE system_id = %s AND kind = %s AND sent_id = %s",
                       key.system_id, kind, sent_id)
        if first and first["contents"] == contents:
            return JSONResponse(first["answer"], first["status"])
        if first:
            attempt = {"kind": kind, f"{kind}_id": sent_id, **contents}
            version = {"id": first["version_id"], "system_id": key.system_id, "company_id": key.company_id}
            history.record(cursor, version, key, "resend_refused", attempt)
            return JSONResponse({"code": "id_reused", "message": ID_REUSED}, 409)
        status, answer, version_id = take(cursor, db.now())
        db.insert(cursor, "monitoring_sends", company_id=key.company_id, system_id=key.system_id, kind=kind,
                  sent_id=sent_id, contents=Json(contents), version_id=version_id, status=status, answer=Json(answer))
        return JSONResponse(answer, status)


@router.post("/monitoring/results", status_code=201, responses=refusals(400, 404, 409, 422))
def send_result(body: models.Result, key: Sender):
    contents = content.plain({"test": body.test, "value": body.value, "measured_at": body.measured_at})

    def take(cursor, received):
        version, approved = standing(cursor, key.system_id)
        test = member(cursor, key.system_id, body.test, version)
        result = {"result_id": body.result_id, "test": body.test, "test_id": test["id"], "value": body.value,
                  "measured_at": body.measured_at, "received_at": received,
                  "passed": content.passes(test, body.value)}
        # Sent while the newest version is approved, a result is judged as a run on a copy of its test.
        judged = {**test, "copied_from_id": test["id"]} if version["state"] == "approved" else test
        try:
            shared.check_run(cursor, judged, body.measured_at, received)
        except Refused as refusal:
            if refusal.body["code"] != "run_before_copied_approval" or result["passed"]:
                raise
            # A failure the approver could not have seen: still refused, and kept in the history.
            history.record(cursor, approved, key, "late_failure_kept", result)
            return 422, refusal.body, approved["id"]
        if version["state"] == "approved" and result["passed"]:
            history.record(cursor, version, key, "result_kept", result)
            answer = {**result, "outcome": "kept_in_history", "version": on(version), "run": None}
            return 201, content.plain(answer), version["id"]
        version, outcome = into_draft(cursor, key, version, "post_market_data", "result")
        if outcome == "opened_version":
            test = db.one(cursor, "SELECT * FROM tests WHERE copied_from_id = %s", test["id"])
        run = shared.add_run(cursor, version, key, test, body.value, body.measured_at, body.result_id, received)
        answer = {**result, "test_id": test["id"], "outcome": outcome, "version": on(version), "run": run["id"]}
        return 201, content.plain(answer), version["id"]

    return send(key, "result", body.result_id, contents, take)


@router.post("/monitoring/incidents", status_code=201, responses=refusals(400, 409, 422))
def send_incident(body: models.Incident, key: Sender):
    def take(cursor, received):
        version, outcome = into_draft(cursor, key, standing(cursor, key.system_id)[0], "incident", "incident")
        row = db.insert(cursor, "incidents", company_id=version["company_id"], version_id=version["id"],
                        incident_id=body.incident_id, summary=body.summary, sent_by=key.key_id,
                        sent_by_name=key.name, received_at=received)
        incident = content.plain(content.incident(row))
        history.record(cursor, version, key, "incident_reported", incident)
        return 201, {**incident, "outcome": outcome, "version": on(version)}, version["id"]

    return send(key, "incident", body.incident_id, {"summary": body.summary}, take)
