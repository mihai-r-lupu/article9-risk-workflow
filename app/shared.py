"""The rules people and monitoring keys share, one definition each.

A person's route makes its own checks first (what it looks up, the state it needs), and a key's
send makes its own; both then come here. `actor` is an account or a key (`history.by`).
"""

from datetime import timedelta

from psycopg.types.json import Jsonb

from . import content, db, history
from .models import Refused, not_found

CLOCK_TOLERANCE = timedelta(seconds=60)  # how far ahead of this server a client's clock may be
COPIED_TEXTS = ("intended_purpose", "misuse_note", "interaction_note", "deployer_note", "vulnerable_note")


def lock_system(cursor, system_id):
    """Taken first by every write: one writer per system at a time."""
    if not db.one(cursor, "SELECT id FROM systems WHERE id = %s FOR UPDATE", system_id):
        raise not_found("system")


def require_system(cursor, system_id):
    if not db.one(cursor, "SELECT 1 FROM systems WHERE id = %s", system_id):
        raise not_found("system")


def withdrawn(record, risk) -> bool:
    """Whether a record, or the risk it belongs to, was withdrawn."""
    return record["withdrawn_reason"] is not None or risk["withdrawn_reason"] is not None


def open_version(cursor, system_id, reason, actor):
    """The next version, copied from the approved one. The caller made sure none is open."""
    source = db.one(cursor, "SELECT * FROM versions WHERE system_id = %s AND state = 'approved'", system_id)
    authors = {name: who for name, who in source["text_changed_by"].items() if name in COPIED_TEXTS}
    account, key = history.by(actor)
    version = db.insert(
        cursor, "versions", company_id=source["company_id"], system_id=system_id,
        number=source["number"] + 1, reason=reason,
        opened_by=account, opened_by_key=key, text_changed_by=Jsonb(authors),
        **{name: source[name] for name in COPIED_TEXTS},
    )
    copy_records(cursor, source["id"], version["id"])
    opened = {"number": version["number"], "copied_from": source["number"],
              "content": content.read(cursor, version)}
    history.record(cursor, version, actor, "version_opened", opened)
    return version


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


def send_back(cursor, version, actor, reason):
    """A version in review goes back to draft, with the reason."""
    version = db.update(cursor, "versions", version["id"], state="draft")
    history.record(cursor, version, actor, "changes_requested", {"reason": reason})
    return version


def check_run(cursor, test, run_at, received):
    """The rules every run meets, in this order."""
    if run_at < test["pass_mark_set_at"]:
        raise Refused(422, "run_before_pass_mark", "The run is dated before the pass mark was set.")
    if run_at > received + CLOCK_TOLERANCE:
        raise Refused(422, "run_in_future", "The run is dated in the future.")
    if test["copied_from_id"]:
        source = db.one(
            cursor,
            "SELECT v.approved_at FROM versions v JOIN risks r ON r.version_id = v.id "
            "JOIN tests t ON t.risk_id = r.id WHERE t.id = %s",
            test["copied_from_id"],
        )
        if run_at <= source["approved_at"]:
            raise Refused(422, "run_before_copied_approval",
                          "This test was copied from an approved version. "
                          "The run must be dated after that approval.")


def add_run(cursor, version, actor, test, value, run_at, evidence, received):
    """A checked run, recorded by the account that typed it or sent by a key, as the answer shows it."""
    account, key = history.by(actor)
    run = content.record_of(db.insert(
        cursor, "runs", company_id=version["company_id"], test_id=test["id"], value=value, run_at=run_at,
        evidence=evidence, recorded_by=account, sent_by=key,
        sent_by_name=None if key is None else actor.name, recorded_at=received))
    history.record(cursor, version, actor, "run_recorded", run)
    return content.plain({**content.sent(run), "passed": content.passes(test, run["value"])})
