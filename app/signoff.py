"""The rules of signing off a version, one definition each.

`approve` applies them to a version in review. The history check applies them again to every
signed-off version, so an approval written straight into the database has to meet them too.
"""

from datetime import timezone

from pydantic import ConfigDict, TypeAdapter, ValidationError

from . import content, db, models

# Deciding on a version is not working on it. Any other event of a version is.
DECISIONS = ("changes_requested", "version_approved", "version_superseded")
TEXT = TypeAdapter(models.Required, config=ConfigDict(str_strip_whitespace=True))  # as in a request
ACCEPTANCES = TypeAdapter(list[models.Acceptance])


def is_work(event) -> bool:
    """Work as the approval rule counts it: an event of a version that is not a decision."""
    return event["version_id"] is not None and event["action"] not in DECISIONS


def worked_on(cursor, version, account_id) -> bool:
    """Whether this account opened, changed or submitted the version, or last wrote part of it."""
    # The last author of each text and record, which may date from an earlier version.
    wrote_text = version["text_changed_by"]
    if not isinstance(wrote_text, dict) or not all(type(who) is int for who in wrote_text.values()):
        return True  # altered in the database: nobody can be ruled out
    wrote_record = db.many(
        cursor,
        "SELECT changed_by FROM risks WHERE version_id = %s "
        "UNION SELECT m.changed_by FROM measures m JOIN risks r ON r.id = m.risk_id WHERE r.version_id = %s "
        "UNION SELECT t.changed_by FROM tests t JOIN risks r ON r.id = t.risk_id WHERE r.version_id = %s",
        *[version["id"]] * 3,
    )
    events = db.many(cursor, "SELECT version_id, actor, action FROM events WHERE version_id = %s", version["id"])
    workers = [event["actor"] for event in events if is_work(event)]
    workers += [*wrote_text.values(), *(row["changed_by"] for row in wrote_record)]
    return account_id in workers


def judged_acceptable(judgement, acceptable) -> bool:
    try:
        TEXT.validate_python(judgement)
    except ValidationError:
        return False
    return acceptable is True


def reviewed_later(next_review_date, approved_at) -> bool:
    """The next review is after the day of the approval, that day counted in UTC."""
    if next_review_date is None or approved_at is None:
        return False
    return next_review_date > approved_at.astimezone(timezone.utc).date()


def unmatched(set_aside, acceptances):
    """Whether something named is not on the list or named twice, and the items nobody named."""
    listed = [(item["kind"], item["id"]) for item in set_aside]
    named = [(item.kind, item.id) for item in acceptances]
    unknown = len(named) != len(set(named)) or not set(named) <= set(listed)
    return unknown, [{"kind": kind, "id": record_id} for kind, record_id in listed if (kind, record_id) not in named]


def broken_rule(cursor, version, approver) -> str | None:
    """The first rule a signed-off version does not meet, as the end of "was approved ..."."""
    current = content.read(cursor, version)
    if worked_on(cursor, version, approver):
        return "by someone who worked on it"
    if content.gaps(version["id"], current):
        return "with gaps"
    if not judged_acceptable(version["overall_residual_judgement"], version["overall_residual_acceptable"]):
        return "without its overall residual risk judged acceptable"
    if not reviewed_later(version["next_review_date"], version["approved_at"]):
        return "without a later review date"
    try:
        acceptances = ACCEPTANCES.validate_python(version["accepted_set_aside"])
    except ValidationError:
        acceptances = None
    if acceptances is None or any(unmatched(content.set_aside(cursor, version, current), acceptances)):
        return "without accepting everything set aside"
    return None
