"""The history: one hash chain of events per system, and the check that nothing moved."""

from psycopg.types.json import Json

from . import content, db

START = "0" * 64  # the "previous hash" of a system's first event
HASHED = ("system_id", "version_id", "actor", "action", "data", "at", "previous_hash")
APPROVAL_FIELDS = (
    "overall_residual_judgement", "overall_residual_acceptable", "next_review_date",
    "approved_by", "approved_at", "approved_fingerprint",
)


def record(cursor, version, actor, action, data) -> None:
    """Append one event. The caller holds the system lock, so the chain cannot fork."""
    last = db.one(
        cursor, "SELECT hash FROM events WHERE system_id = %s ORDER BY id DESC LIMIT 1", version["system_id"]
    )
    event = {
        "system_id": version["system_id"],
        "version_id": version["id"],
        "actor": actor,
        "action": action,
        "data": content.plain(data),
        "at": db.now(),
        "previous_hash": last["hash"] if last else START,
    }
    db.insert(cursor, "events", **{**event, "data": Json(event["data"])}, hash=content.digest(event))


def verify(cursor, system_id) -> dict:
    """Recompute the chain, then hold each signed-off version against its approval event."""

    def broken(problem):
        return {"ok": False, "problem": problem}

    events = db.many(cursor, "SELECT * FROM events WHERE system_id = %s ORDER BY id", system_id)
    previous = START
    for event in events:
        if event["previous_hash"] != previous:
            return broken(f"Event {event['id']} does not follow the event before it.")
        if event["hash"] != content.digest({name: event[name] for name in HASHED}):
            return broken(f"Event {event['id']} does not match its hash.")
        previous = event["hash"]

    approvals = {e["version_id"]: e["data"] for e in events if e["action"] == "version_approved"}
    signed_off = db.many(
        cursor,
        "SELECT * FROM versions WHERE system_id = %s AND state IN ('approved', 'superseded') ORDER BY number",
        system_id,
    )
    for version in signed_off:
        approval = approvals.get(version["id"])
        if approval is None:
            return broken(f"Version {version['number']} has no approval event.")
        if content.fingerprint(version, content.read(cursor, version)) != approval["approved_fingerprint"]:
            return broken(f"The content of version {version['number']} differs from what was approved.")
        for name in APPROVAL_FIELDS:
            if content.plain(version[name]) != approval[name]:
                return broken(f"The {name} of version {version['number']} differs from its approval event.")
    return {"ok": True, "events": len(events)}
