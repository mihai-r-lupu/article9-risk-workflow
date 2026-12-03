"""The history: one hash chain of events per system, and the check that nothing moved."""

import json

from psycopg import sql
from psycopg.types.json import Json

from . import content, db, roles, signoff

START = "0" * 64  # the "previous hash" of a system's first event
HASHED = ("company_id", "system_id", "version_id", "actor", "actor_key", "actor_name", "action", "data",
          "at", "previous_hash")
# Every stored field of an event: its id, what its hash covers, and the hash.
FIELDS = ("id", *HASHED, "hash")
APPROVAL_FIELDS = (
    "overall_residual_judgement", "overall_residual_acceptable", "next_review_date",
    "approved_by", "approved_at", "approved_fingerprint", "accepted_set_aside",
)
# The actions that move a version: (the state it must be in, the state it is in afterwards).
# Every other action changes content, which only a draft allows.
STEPS = {
    "system_created": (None, "draft"),
    "version_opened": (None, "draft"),
    "version_submitted": ("draft", "in_review"),
    "changes_requested": ("in_review", "draft"),
    "version_approved": ("in_review", "approved"),
    "version_superseded": ("approved", "superseded"),
}
# The actions that neither need nor change a version state, whatever version their event names.
NO_STATE = {roles.GIVEN, roles.REMOVED, "result_kept", "resend_refused", "late_failure_kept"}
# Exactly what a monitoring key can do.
KEY_ACTIONS = {"version_opened", "changes_requested", "run_recorded", "incident_reported",
               "result_kept", "resend_refused", "late_failure_kept"}
# What the data of these actions always carries. Every event's data is an object.
ALWAYS = {
    "system_created": ("number",), "version_opened": ("number",),
    "changes_requested": ("reason",), "version_approved": APPROVAL_FIELDS,
}


def by(actor) -> tuple:
    """(account id, key id) of whoever acts, an account or a monitoring key: exactly one is set."""
    key = getattr(actor, "key_id", None)  # a key has no account id at all
    return (None, key) if key is not None else (actor.id, None)


def record(cursor, version, actor, action, data) -> None:
    """Append one event, with who acted and the name they have now.

    The caller holds the system lock, so the chain cannot fork.
    """
    account, key = by(actor)
    last = db.one(
        cursor, "SELECT hash FROM events WHERE system_id = %s ORDER BY id DESC LIMIT 1", version["system_id"]
    )
    event = {
        "company_id": version["company_id"],
        "system_id": version["system_id"],
        "version_id": version["id"],
        "actor": account,
        "actor_key": key,
        "actor_name": actor.name,
        "action": action,
        "data": content.plain(data),
        "at": db.now(),
        "previous_hash": last["hash"] if last else START,
    }
    db.insert(cursor, "events", **{**event, "data": Json(event["data"])}, hash=content.digest(event))


def replay(events):
    """Each version's state as its events lead to it, or the first event that could not happen."""
    states, numbers, impossible = {}, {}, roles.walk(events).impossible
    for event in events:
        if event["id"] == impossible:
            return None, f"Event {event['id']} could not have happened at that point."
        before, after = STEPS.get(event["action"], ("draft", "draft"))
        data = event["data"]
        complete = isinstance(data, dict) and set(ALWAYS.get(event["action"], ())) <= data.keys()
        moves = event["action"] not in NO_STATE  # its data is checked all the same
        if not complete or moves and states.get(event["version_id"]) != before:
            return None, f"Event {event['id']} could not have happened at that point."
        if not moves:
            continue
        states[event["version_id"]] = after
        if before is None:
            numbers[event["version_id"]] = data["number"]
    # Versions were opened in order, so only the last signed-off one can lack a later one.
    signed_off = [version_id for version_id, state in states.items() if state in ("approved", "superseded")]
    if signed_off and states[signed_off[-1]] == "superseded":
        return None, f"Version {numbers[signed_off[-1]]} was superseded, but no later version was approved."
    return states, None


def events(cursor, system_id) -> list[dict]:
    """Every event of the system in order, every field as stored: the data as its text, which the
    check reads itself, so that unreadable data is a finding."""
    fields = sql.SQL(", ").join(sql.SQL("data::text AS data") if name == "data" else sql.Identifier(name)
                                for name in FIELDS)
    query = sql.SQL("SELECT {} FROM events WHERE system_id = %s ORDER BY id").format(fields)
    return content.plain(db.many(cursor, query, system_id))


def head(cursor, system_id) -> dict:
    """How many events the system has, and the hash of the last one."""
    return db.one(cursor, "SELECT count(*) AS entries, (SELECT hash FROM events WHERE system_id = %s "
                          "ORDER BY id DESC LIMIT 1) AS last FROM events WHERE system_id = %s", system_id, system_id)


def load(cursor, system_id):
    """What the check reads of a system, as stored: its events, and its versions with their content."""
    versions = db.many(cursor, "SELECT * FROM versions WHERE system_id = %s ORDER BY number", system_id)
    return events(cursor, system_id), [{**content.plain(version), "content": content.read(cursor, version)}
                                       for version in versions]


def verify(cursor, system_id) -> dict:
    return check(*load(cursor, system_id))


def check(events, versions) -> dict:
    """Recompute the chain, replay the states, then hold each signed-off version to its approval
    and to the sign-off rules. The service gives it what `load` reads, the receipt checker an export."""

    def broken(problem):
        return {"ok": False, "problem": problem}

    events = [{**event} for event in events]  # the data is read below, where unreadable data is a finding
    previous = START
    for event in events:
        if event["previous_hash"] != previous:
            return broken(f"Event {event['id']} does not follow the event before it.")
        try:
            event["data"] = json.loads(event["data"])
            expected = content.digest({name: event[name] for name in HASHED})
        except (ValueError, RecursionError):  # it cannot be written in the canonical form
            expected = None
        if event["hash"] != expected:
            return broken(f"Event {event['id']} does not match its hash.")
        if event["actor_key"] is not None and event["action"] not in KEY_ACTIONS:
            return broken(f"Event {event['id']} was made by a monitoring key, which cannot do that.")
        previous = event["hash"]

    states, problem = replay(events)
    if problem:
        return broken(problem)
    for version in versions:
        if version["id"] not in states:
            return broken(f"Version {version['number']} has no history.")
    if set(states) - {version["id"] for version in versions}:
        return broken("The history names a version that is not there.")
    for version in versions:
        if version["state"] != states[version["id"]]:
            marked, replayed = (state.replace("_", " ") for state in (version["state"], states[version["id"]]))
            return broken(f"Version {version['number']} is marked {marked}, but its history says {replayed}.")

    approvals = {e["version_id"]: e for e in events if e["action"] == "version_approved"}
    signed_off = [version for version in versions if version["state"] in ("approved", "superseded")]
    for version in signed_off:
        approval = approvals[version["id"]]["data"]
        if content.fingerprint(version, version["content"]) != approval["approved_fingerprint"]:
            return broken(f"The content of version {version['number']} differs from what was approved.")
        for name in APPROVAL_FIELDS:
            if version[name] != approval[name]:
                return broken(f"The {name} of version {version['number']} differs from its approval event.")
    for version in signed_off:
        event = approvals[version["id"]]
        if event["data"]["approved_by"] != event["actor"]:
            return broken(f"The approved_by of version {version['number']} differs from its approval event.")
        if fault := signoff.broken_rule(version, event["actor"], events, versions):
            return broken(f"Version {version['number']} was approved {fault}.")
    unheld = roles.walk(events).unheld
    for version in signed_off:
        if approvals[version["id"]]["id"] in unheld:
            return broken(
                f"Version {version['number']} was approved by someone who was not its approver at the time.")
    return {"ok": True, "events": len(events)}
