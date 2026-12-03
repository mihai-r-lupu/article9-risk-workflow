"""Roles on each AI system: a person is its writer or its approver, never both, over time.

There is no table of roles. Who held which role after each event, who had written or decided
before it, and whether a role event was allowed at its point all come from one walk of the
system's events, and from nothing else. The role routes, the check on every write and the
history check all use that walk.
"""

import json
from dataclasses import dataclass, field

from . import db, signoff
from .models import Refused

GIVEN, REMOVED = "role_given", "role_removed"
ROLES = ("writer", "approver")
MISSING = object()  # a previous_role the event does not carry
RULES = {  # the rules for giving a role, as a refusal names each one
    "own_role": "You cannot give yourself a role.",
    "wrote_on_system": "This person has written on this system, so they cannot be its approver.",
    "decided_on_system": "This person has approved or sent back a version of this system, "
                         "so they cannot be its writer.",
}
NEEDED = {
    "writer": ("writer_only", "Only a writer of this system can do this."),
    "approver": ("approver_only", "Only an approver of this system can do this."),
}


@dataclass
class Standing:
    """Where a system's events leave its people."""

    held: dict = field(default_factory=dict)  # account id -> the role it holds
    wrote: set = field(default_factory=set)  # did work the approval rule counts
    decided: set = field(default_factory=set)  # sent back, approved or superseded a version
    impossible: int | None = None  # the first role event the service could not have written
    unheld: set = field(default_factory=set)  # approval events by someone not holding approver


def refusal(standing, giver, account, role):
    """The first rule that giving this role breaks, as its code, or None."""
    if giver == account:
        return "own_role"
    if role == "approver" and account in standing.wrote:
        return "wrote_on_system"
    if role == "writer" and account in standing.decided:
        return "decided_on_system"
    return None


def changed(standing, event) -> bool:
    """Apply a role event as written; whether the service could have written it at that point.

    Data the service does not write changes no role.
    """
    data = event["data"]
    if not (isinstance(data, dict) and type(data.get("account")) is int and data.get("role") in ROLES):
        return False
    account, role = data["account"], data["role"]
    before = standing.held.pop(account, None)  # a removal leaves no role, whichever it names
    if event["action"] == REMOVED:
        return before == role
    allowed = refusal(standing, event["actor"], account, role) is None
    standing.held[account] = role
    return allowed and data.get("previous_role", MISSING) == before


def walk(events) -> Standing:
    """Follow a system's events in order. The events are all it reads."""
    standing = Standing()
    for event in events:
        if event["action"] in (GIVEN, REMOVED):
            if not changed(standing, event) and standing.impossible is None:
                standing.impossible = event["id"]
        elif signoff.is_work(event):
            standing.wrote.add(event["actor"])
        elif event["action"] in signoff.DECISIONS:
            if event["action"] == "version_approved" and standing.held.get(event["actor"]) != "approver":
                standing.unheld.add(event["id"])
            standing.decided.add(event["actor"])
    return standing


def of_system(cursor, system_id) -> Standing:
    """The walk of a system's events as they are stored now."""
    events = db.many(cursor, "SELECT id, version_id, actor, action, data::text AS data FROM events "
                             "WHERE system_id = %s ORDER BY id", system_id)
    for event in events:
        try:
            event["data"] = json.loads(event["data"]) if event["action"] in (GIVEN, REMOVED) else None
        except (ValueError, RecursionError):
            event["data"] = None  # not data the service writes
    return walk(events)


def require(cursor, system_id, actor, role):
    """Asked after the system lock: the caller holds this role on the system now."""
    if of_system(cursor, system_id).held.get(actor.id) != role:
        raise Refused(403, *NEEDED[role])


def refused(rule):
    return Refused(409, rule, RULES[rule])


def listed(cursor, system_id):
    """Every account holding a role now, by account id, with its name now and whether it is disabled."""
    held = of_system(cursor, system_id).held
    found = db.many(cursor, "SELECT id, name, disabled_at FROM accounts WHERE id = ANY(%s) ORDER BY id", list(held))
    return [{"account_id": account["id"], "name": account["name"], "role": held[account["id"]],
             "disabled": account["disabled_at"] is not None} for account in found]
