"""Article 9 risk management: the HTTP API and the rules it enforces.

Every write to an existing system follows one order: lock the system, read the state, check
the rules, change the rows, append the history event. All of it commits together or not at all.
"""

import json
from collections import defaultdict
from datetime import timedelta

import psycopg
from fastapi import Depends, FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from psycopg.types.json import Jsonb
from starlette.exceptions import HTTPException

from . import content, db, history, models, roles, sign_in, signoff
from .models import Refused, not_found, refusals
from .sign_in import Actor, Admin

CLOCK_TOLERANCE = timedelta(seconds=60)  # how far ahead of this server a client's clock may be
COPIED_TEXTS = ("intended_purpose", "misuse_note", "interaction_note", "deployer_note", "vulnerable_note")
OWNING_VERSION = {
    "versions": "SELECT id, system_id FROM versions WHERE id = %s",
    "risks": "SELECT v.id, v.system_id FROM versions v JOIN risks r ON r.version_id = v.id WHERE r.id = %s",
    "measures": "SELECT v.id, v.system_id FROM versions v JOIN risks r ON r.version_id = v.id "
                "JOIN measures m ON m.risk_id = r.id WHERE m.id = %s",
    "tests": "SELECT v.id, v.system_id FROM versions v JOIN risks r ON r.version_id = v.id "
             "JOIN tests t ON t.risk_id = r.id WHERE t.id = %s",
}

# Every route asks who is signed in (sign_in.OPEN excepted), and any route can answer 401.
app = FastAPI(title="Article 9 risk management", dependencies=[Depends(sign_in.signed_in)],
              responses=refusals(401))
app.include_router(sign_in.router)


def openapi():
    """The open routes ask for no token, so /docs shows none for them."""
    schema = FastAPI.openapi(app)
    for method, path in sign_in.OPEN:
        schema["paths"][path][method.lower()].pop("security", None)
    return schema


app.openapi = openapi


# --- Errors: always {"code": ..., "message": ...} ---------------------------------------

def error(status, code, message):
    return JSONResponse({"code": code, "message": message}, status)


# A change to something that exists, sent with a body. 400: the body cannot be read at all,
# for instance because it is not UTF-8. 403: the caller does not hold the role it needs.
CHANGE = refusals(400, 401, 403, 404, 409, 422)


@app.exception_handler(Refused)
def refused(request, refusal):
    return JSONResponse(refusal.body, refusal.status, refusal.headers)


@app.exception_handler(RequestValidationError)
def invalid_request(request, exception):
    # Name the field and the fault; never echo the value (NaN cannot even be written as JSON).
    first = exception.errors()[0]
    field = ".".join(str(part) for part in first["loc"] if part != "body")
    return error(422, "invalid_input", f"{field}: {first['msg']}")


@app.exception_handler(HTTPException)
def http_error(request, exception):
    code = {404: "not_found", 405: "method_not_allowed"}.get(exception.status_code, "http_error")
    return error(exception.status_code, code, str(exception.detail))


@app.exception_handler(psycopg.errors.UniqueViolation)
def clash(request, exception):
    return error(409, "conflict", "Someone else changed this at the same time. Read it again.")


@app.exception_handler(psycopg.DataError)
def unstorable(request, exception):
    return error(422, "invalid_input", "The database cannot store this value.")


# --- Locking and the rules shared by writes ----------------------------------------------

def lock_system(cursor, system_id):
    """Taken first by every write: one writer per system at a time."""
    if not db.one(cursor, "SELECT id FROM systems WHERE id = %s FOR UPDATE", system_id):
        raise not_found("system")


def locked_version(cursor, table, record_id, actor, role, draft_only=True):
    """Lock the system that owns the record, check the caller's role, then read the owning version.

    Finding the owner follows only links that never change; role and state are read after the lock.
    """
    owner = db.one(cursor, OWNING_VERSION[table], record_id)
    if not owner:
        raise not_found(table.removesuffix("s"))
    lock_system(cursor, owner["system_id"])
    roles.require(cursor, owner["system_id"], actor, role)
    version = db.one(cursor, "SELECT * FROM versions WHERE id = %s", owner["id"])
    if draft_only and version["state"] != "draft":
        raise Refused(409, "not_draft", "Only a draft can be changed.")
    return version


def writable(cursor, table, record_id, actor):
    """A record of a draft, where neither it nor its risk has been withdrawn."""
    version = locked_version(cursor, table, record_id, actor, "writer")
    row = db.one(cursor, f"SELECT * FROM {table} WHERE id = %s", record_id)
    risk = row if table == "risks" else db.one(cursor, "SELECT * FROM risks WHERE id = %s", row["risk_id"])
    if row["withdrawn_reason"] is not None or risk["withdrawn_reason"] is not None:
        raise Refused(409, "withdrawn", "This record was withdrawn, so it cannot change.")
    return version, row


def require_state(version, state, move):
    if version["state"] != state:
        current = version["state"].replace("_", " ")
        raise Refused(409, "wrong_state", f"A version that is {current} cannot be {move}.")


def add(cursor, version, actor, table, action, **values):
    row = db.insert(cursor, table, **values, changed_by=actor.id)
    history.record(cursor, version, actor, action, row)
    return content.plain(row)


def change(cursor, version, actor, table, row, values, action):
    """Apply what differs. A request that changes nothing writes nothing and credits nobody."""
    values = {name: value for name, value in values.items() if row[name] != value}
    if values:
        row = db.update(cursor, table, row["id"], **values, changed_by=actor.id)
        history.record(cursor, version, actor, action, row)
    return content.plain(row)


def changes_requested(cursor, version):
    """Who sent the draft back, why and when: the latest time, and only while it is a draft."""
    if version["state"] != "draft":
        return None
    event = db.one(
        cursor,
        "SELECT actor, actor_name, data::text AS data, at FROM events "
        "WHERE version_id = %s AND action = 'changes_requested' ORDER BY id DESC LIMIT 1",
        version["id"],
    )
    if not event:
        return None
    try:
        reason = json.loads(event["data"])["reason"]
        reason.encode()  # fails unless it is a text that an answer can carry
    except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
        reason = None  # the event was not written by this service
    return content.plain(
        {"by": event["actor"], "by_name": event["actor_name"], "reason": reason, "at": event["at"]})


def view(cursor, version):
    body = content.read(cursor, version)
    approval = {name: version[name] for name in history.APPROVAL_FIELDS}
    system = db.one(cursor, "SELECT name FROM systems WHERE id = %s", version["system_id"])
    return {
        **{name: version[name] for name in ("id", "system_id", "number", "state")},
        "system_name": system["name"],
        "content": body,
        "fingerprint": content.fingerprint(version, body),
        "gaps": content.gaps(version["id"], body),
        "set_aside": content.set_aside(cursor, version, body),
        "changes_requested": changes_requested(cursor, version),
        "approval": content.plain(approval) if version["approved_at"] else None,
    }


def require_complete(gaps):
    if gaps:
        raise Refused(409, "incomplete", "The assessment still has gaps.", gaps=gaps)


# --- Systems and versions ----------------------------------------------------------------

@app.get("/systems")
def list_systems():
    with db.transaction(snapshot=True) as cursor:
        versions = defaultdict(list)
        for version in db.many(cursor, "SELECT id, system_id, number, state, reason FROM versions ORDER BY number"):
            versions[version.pop("system_id")].append(version)
        systems = db.many(cursor, "SELECT id, name FROM systems ORDER BY id")
        return [{**system, "versions": versions[system["id"]]} for system in systems]


@app.post("/systems", status_code=201, responses=refusals(400, 401, 403, 422))
def create_system(body: models.NewSystem, actor: Admin):
    with db.transaction() as cursor:
        system = db.insert(cursor, "systems", name=body.name)
        version = db.insert(
            cursor, "versions", system_id=system["id"], number=1, reason="initial", opened_by=actor.id,
            intended_purpose=body.intended_purpose, text_changed_by=Jsonb({"intended_purpose": actor.id}),
        )
        created = {**body.model_dump(), "number": 1, "reason": "initial"}
        history.record(cursor, version, actor, "system_created", created)
        return {"id": system["id"], "name": system["name"], "version": view(cursor, version)}


@app.post("/systems/{system_id}/versions", status_code=201, responses=CHANGE)
def reopen(system_id: int, body: models.Reopen, actor: Actor):
    with db.transaction() as cursor:
        lock_system(cursor, system_id)
        roles.require(cursor, system_id, actor, "writer")
        if db.one(cursor, "SELECT 1 FROM versions WHERE system_id = %s AND state IN ('draft', 'in_review')",
                  system_id):
            raise Refused(409, "open_version_exists", "This system already has a version being worked on.")
        source = db.one(cursor, "SELECT * FROM versions WHERE system_id = %s AND state = 'approved'", system_id)
        authors = {name: who for name, who in source["text_changed_by"].items() if name in COPIED_TEXTS}
        version = db.insert(
            cursor, "versions", system_id=system_id, number=source["number"] + 1, reason=body.reason,
            opened_by=actor.id, text_changed_by=Jsonb(authors), **{name: source[name] for name in COPIED_TEXTS},
        )
        copy_records(cursor, source["id"], version["id"])
        opened = {"number": version["number"], "copied_from": source["number"],
                  "content": content.read(cursor, version)}
        history.record(cursor, version, actor, "version_opened", opened)
        return view(cursor, version)


def copy_records(cursor, old_version_id, new_version_id):
    """Live records only, each keeping who last changed it. Tests come without their runs."""
    live = "AND withdrawn_reason IS NULL ORDER BY id"

    def copy(table, row, **changes):
        values = {name: value for name, value in row.items() if name != "id"}
        return db.insert(cursor, table, **{**values, **changes})

    for risk in db.many(cursor, f"SELECT * FROM risks WHERE version_id = %s {live}", old_version_id):
        new_risk = copy("risks", risk, version_id=new_version_id)
        for measure in db.many(cursor, f"SELECT * FROM measures WHERE risk_id = %s {live}", risk["id"]):
            copy("measures", measure, risk_id=new_risk["id"])
        for test in db.many(cursor, f"SELECT * FROM tests WHERE risk_id = %s {live}", risk["id"]):
            copy("tests", test, risk_id=new_risk["id"], copied_from_id=test["id"])


@app.get("/versions/{version_id}", responses=refusals(404, 422))
def read_version(version_id: int):
    with db.transaction(snapshot=True) as cursor:
        version = db.one(cursor, "SELECT * FROM versions WHERE id = %s", version_id)
        if not version:
            raise not_found("version")
        return view(cursor, version)


@app.patch("/versions/{version_id}", responses=CHANGE)
def change_version(version_id: int, body: models.VersionPatch, actor: Actor):
    with db.transaction() as cursor:
        version = locked_version(cursor, "versions", version_id, actor, "writer")
        values = {k: v for k, v in body.model_dump(exclude_unset=True).items() if version[k] != v}
        if values:
            authors = {**version["text_changed_by"], **dict.fromkeys(values, actor.id)}
            version = db.update(cursor, "versions", version_id, **values, text_changed_by=Jsonb(authors))
            history.record(cursor, version, actor, "version_changed", values)
        return view(cursor, version)


# --- Sign-off ----------------------------------------------------------------------------

@app.post("/versions/{version_id}/submit",
          responses=refusals(401, 403, 404, 409, 422, conflict=models.SubmitConflict))
def submit(version_id: int, actor: Actor):
    with db.transaction() as cursor:
        version = locked_version(cursor, "versions", version_id, actor, "writer", draft_only=False)
        require_state(version, "draft", "submitted")
        require_complete(content.gaps(version_id, content.read(cursor, version)))
        version = db.update(cursor, "versions", version_id, state="in_review")
        history.record(cursor, version, actor, "version_submitted", {})
        return view(cursor, version)


@app.post("/versions/{version_id}/request-changes", responses=CHANGE)
def request_changes(version_id: int, body: models.Reason, actor: Actor):
    with db.transaction() as cursor:
        version = locked_version(cursor, "versions", version_id, actor, "approver", draft_only=False)
        require_state(version, "in_review", "sent back")
        version = db.update(cursor, "versions", version_id, state="draft")
        history.record(cursor, version, actor, "changes_requested", body.model_dump())
        return view(cursor, version)


def require_accepted(set_aside, acceptances):
    """The approver names each set-aside item of the version once, and nothing else."""
    unknown, missing = signoff.unmatched(set_aside, acceptances)
    if unknown:
        raise Refused(422, "invalid_input",
                      "accepted_set_aside: each set-aside item of this version once, and nothing else.")
    if missing:
        raise Refused(409, "set_aside_not_accepted",
                      "Approval needs every set-aside item accepted, each with a reason.", missing=missing)


@app.post("/versions/{version_id}/approve",
          responses=refusals(400, 401, 403, 404, 409, 422, conflict=models.ApproveConflict))
def approve(version_id: int, body: models.Approval, actor: Actor):
    with db.transaction() as cursor:
        version = locked_version(cursor, "versions", version_id, actor, "approver", draft_only=False)
        require_state(version, "in_review", "approved")
        current = content.read(cursor, version)
        if body.fingerprint != content.fingerprint(version, current):
            raise Refused(409, "stale_fingerprint",
                          "The content changed after you read it. Read it again before approving.")
        if signoff.worked_on(cursor, version, actor.id):  # the second guard, behind the approver role
            raise Refused(403, "approver_conflict",
                          "You worked on this version, so someone else has to approve it.")
        require_complete(content.gaps(version_id, current))
        if not signoff.judged_acceptable(body.overall_residual_judgement, body.overall_residual_acceptable):
            raise Refused(422, "residual_not_acceptable",
                          "Approval needs the overall residual risk to be judged acceptable.")
        approved_at = db.now()  # one reading: the day checked is the day recorded
        if not signoff.reviewed_later(body.next_review_date, approved_at):
            raise Refused(422, "invalid_input", "next_review_date: must be after today.")
        require_accepted(content.set_aside(cursor, version, current), body.accepted_set_aside)

        previous = db.one(
            cursor,
            "UPDATE versions SET state = 'superseded' WHERE system_id = %s AND state = 'approved' RETURNING *",
            version["system_id"],
        )
        if previous:
            history.record(cursor, previous, actor, "version_superseded", {"superseded_by": version["number"]})
        version = db.update(
            cursor, "versions", version_id, state="approved",
            overall_residual_judgement=body.overall_residual_judgement,
            overall_residual_acceptable=body.overall_residual_acceptable,
            next_review_date=body.next_review_date,
            approved_by=actor.id, approved_at=approved_at, approved_fingerprint=body.fingerprint,
            accepted_set_aside=Jsonb([item.model_dump() for item in body.accepted_set_aside]),
        )
        approval = {name: version[name] for name in history.APPROVAL_FIELDS}
        history.record(cursor, version, actor, "version_approved", approval)
        return view(cursor, version)


# --- Records of a draft ------------------------------------------------------------------

def edit(table, record_id, actor, action, values):
    """Change fields of one record that is already there."""
    with db.transaction() as cursor:
        version, row = writable(cursor, table, record_id, actor)
        return change(cursor, version, actor, table, row, values, action)


@app.post("/versions/{version_id}/risks", status_code=201, responses=CHANGE)
def add_risk(version_id: int, body: models.NewRisk, actor: Actor):
    with db.transaction() as cursor:
        version = locked_version(cursor, "versions", version_id, actor, "writer")
        return add(cursor, version, actor, "risks", "risk_added", version_id=version_id, **body.model_dump())


@app.patch("/risks/{risk_id}", responses=CHANGE)
def change_risk(risk_id: int, body: models.RiskPatch, actor: Actor):
    return edit("risks", risk_id, actor, "risk_changed", body.model_dump(exclude_unset=True))


@app.post("/risks/{risk_id}/withdraw", responses=CHANGE)
def withdraw_risk(risk_id: int, body: models.Reason, actor: Actor):
    return edit("risks", risk_id, actor, "risk_withdrawn", {"withdrawn_reason": body.reason})


@app.post("/risks/{risk_id}/outside-scope", responses=CHANGE)
def mark_outside_scope(risk_id: int, body: models.Reason, actor: Actor):
    return edit("risks", risk_id, actor, "risk_marked_outside_scope", {"outside_scope_reason": body.reason})


@app.post("/risks/{risk_id}/in-scope", responses=refusals(401, 403, 404, 409, 422))
def mark_in_scope(risk_id: int, actor: Actor):
    return edit("risks", risk_id, actor, "risk_back_in_scope", {"outside_scope_reason": None})


@app.post("/risks/{risk_id}/measures", status_code=201, responses=CHANGE)
def add_measure(risk_id: int, body: models.NewMeasure, actor: Actor):
    with db.transaction() as cursor:
        version, _ = writable(cursor, "risks", risk_id, actor)
        return add(cursor, version, actor, "measures", "measure_added", risk_id=risk_id, **body.model_dump())


@app.patch("/measures/{measure_id}", responses=CHANGE)
def change_measure(measure_id: int, body: models.MeasurePatch, actor: Actor):
    return edit("measures", measure_id, actor, "measure_changed", body.model_dump(exclude_unset=True))


@app.post("/measures/{measure_id}/withdraw", responses=CHANGE)
def withdraw_measure(measure_id: int, body: models.Reason, actor: Actor):
    return edit("measures", measure_id, actor, "measure_withdrawn", {"withdrawn_reason": body.reason})


@app.post("/risks/{risk_id}/tests", status_code=201, responses=CHANGE)
def add_test(risk_id: int, body: models.NewTest, actor: Actor):
    with db.transaction() as cursor:
        version, _ = writable(cursor, "risks", risk_id, actor)
        return add(cursor, version, actor, "tests", "test_added",
                   risk_id=risk_id, pass_mark_set_at=db.now(), **body.model_dump())


@app.patch("/tests/{test_id}", responses=CHANGE)
def change_test(test_id: int, body: models.TestPatch, actor: Actor):
    with db.transaction() as cursor:
        version, test = writable(cursor, "tests", test_id, actor)
        values = {k: v for k, v in body.model_dump(exclude_unset=True).items() if test[k] != v}
        if values:
            if db.one(cursor, "SELECT 1 FROM runs WHERE test_id = %s LIMIT 1", test_id):
                raise Refused(409, "pass_mark_frozen",
                              "This test already has a result, so its pass mark cannot change. "
                              "Withdraw it with a reason and add a new test.")
            values["pass_mark_set_at"] = db.now()
        return change(cursor, version, actor, "tests", test, values, "test_changed")


@app.post("/tests/{test_id}/withdraw", responses=CHANGE)
def withdraw_test(test_id: int, body: models.Reason, actor: Actor):
    return edit("tests", test_id, actor, "test_withdrawn", {"withdrawn_reason": body.reason})


# --- Test runs ---------------------------------------------------------------------------

@app.post("/tests/{test_id}/runs", status_code=201, responses=CHANGE)
def record_run(test_id: int, body: models.NewRun, actor: Actor):
    with db.transaction() as cursor:
        version, test = writable(cursor, "tests", test_id, actor)
        received = db.now()
        if body.run_at < test["pass_mark_set_at"]:
            raise Refused(422, "run_before_pass_mark", "The run is dated before the pass mark was set.")
        if body.run_at > received + CLOCK_TOLERANCE:
            raise Refused(422, "run_in_future", "The run is dated in the future.")
        if test["copied_from_id"]:
            source = db.one(
                cursor,
                "SELECT v.approved_at FROM versions v JOIN risks r ON r.version_id = v.id "
                "JOIN tests t ON t.risk_id = r.id WHERE t.id = %s",
                test["copied_from_id"],
            )
            if body.run_at <= source["approved_at"]:
                raise Refused(422, "run_before_copied_approval",
                              "This test was copied from an approved version. "
                              "The run must be dated after that approval.")
        run = db.insert(cursor, "runs", test_id=test_id, **body.model_dump(),
                        recorded_by=actor.id, recorded_at=received)
        history.record(cursor, version, actor, "run_recorded", run)
        return content.plain({**run, "passed": content.passes(test, run["value"])})


# --- Reviews due and history -------------------------------------------------------------

@app.get("/reviews/due")
def reviews_due():
    with db.transaction(snapshot=True) as cursor:
        return db.many(
            cursor,
            "SELECT s.id AS system_id, s.name, v.id AS version_id, v.number, v.next_review_date "
            "FROM versions v JOIN systems s ON s.id = v.system_id "
            "WHERE v.state = 'approved' AND v.next_review_date <= %s ORDER BY v.next_review_date, s.id",
            db.now().date(),
        )


def require_system(cursor, system_id):
    if not db.one(cursor, "SELECT 1 FROM systems WHERE id = %s", system_id):
        raise not_found("system")


@app.get("/systems/{system_id}/events", responses=refusals(404, 422))
def list_events(system_id: int):
    with db.transaction(snapshot=True) as cursor:
        require_system(cursor, system_id)
        return content.plain(db.many(cursor, "SELECT * FROM events WHERE system_id = %s ORDER BY id", system_id))


@app.get("/systems/{system_id}/history/verify", responses=refusals(404, 422))
def verify_history(system_id: int):
    with db.transaction(snapshot=True) as cursor:
        require_system(cursor, system_id)
        return history.verify(cursor, system_id)


# --- Roles on each system ----------------------------------------------------------------

SYSTEM_ONLY = None  # the version of a role event: it belongs to the system, not to a version


@app.get("/systems/{system_id}/roles", responses=refusals(404, 422))
def list_roles(system_id: int):
    with db.transaction(snapshot=True) as cursor:
        require_system(cursor, system_id)
        return roles.listed(cursor, system_id)


@app.post("/systems/{system_id}/roles", responses=refusals(400, 403, 404, 409, 422))
def give_role(system_id: int, body: models.NewRole, admin: Admin):
    """Give a role, or change the one held. Taken under the system lock, like every write."""
    with db.transaction() as cursor:
        lock_system(cursor, system_id)
        account = sign_in.company_account(cursor, admin, body.account_id)
        standing = roles.of_system(cursor, system_id)
        rule = roles.refusal(standing, admin.id, account["id"], body.role)
        if rule == "own_role":
            raise roles.refused(rule)
        sign_in.require_enabled(account)
        before = standing.held.get(account["id"])
        if before != body.role:
            if rule:
                raise roles.refused(rule)
            given = {"account": account["id"], "name": account["name"], "role": body.role, "previous_role": before}
            history.record(cursor, {"system_id": system_id, "id": SYSTEM_ONLY}, admin, roles.GIVEN, given)
        return roles.listed(cursor, system_id)


@app.post("/systems/{system_id}/roles/{account_id}/remove", responses=refusals(403, 404, 422))
def remove_role(system_id: int, account_id: int, admin: Admin):
    with db.transaction() as cursor:
        lock_system(cursor, system_id)
        account = sign_in.company_account(cursor, admin, account_id)
        if held := roles.of_system(cursor, system_id).held.get(account_id):
            removed = {"account": account_id, "name": account["name"], "role": held}
            history.record(cursor, {"system_id": system_id, "id": SYSTEM_ONLY}, admin, roles.REMOVED, removed)
        return roles.listed(cursor, system_id)
