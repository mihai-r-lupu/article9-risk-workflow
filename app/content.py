"""What a version says: its content, the fingerprint of that content, and its gaps."""

import hashlib
import json
from collections import defaultdict
from datetime import date, datetime, timezone

from . import db

TEXT_FIELDS = (
    "intended_purpose", "misuse_note", "interaction_note",
    "deployer_note", "vulnerable_note", "post_market_note",
)
PASS_MARK = ("metric", "comparator", "threshold")
INCIDENT = ("id", "incident_id", "summary", "sent_by", "sent_by_name", "received_at")


def plain(value):
    """A JSON-ready copy that does not depend on the connection's time zone."""
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).isoformat()
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, dict):
        return {key: plain(item) for key, item in value.items()}
    if isinstance(value, list):
        return [plain(item) for item in value]
    return value


def digest(value) -> str:
    """SHA-256 of one canonical JSON spelling of the value."""
    text = json.dumps(plain(value), sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return hashlib.sha256(text.encode()).hexdigest()


def sent(row) -> dict:
    """A run or an incident as a read shows it: the key that sent it, by id and name, or None."""
    row = dict(row)
    name = row.pop("sent_by_name")
    row["sent_by"] = None if row["sent_by"] is None else {"id": row["sent_by"], "name": name}
    return row


def incident(row) -> dict:
    return sent({name: row[name] for name in INCIDENT})


def record_of(row) -> dict:
    """A stored record as answers and the history carry it: its company is not part of what it says."""
    return {name: value for name, value in row.items() if name != "company_id"}


def passes(test, value) -> bool:
    return value >= test["threshold"] if test["comparator"] == ">=" else value <= test["threshold"]


def read(cursor, version) -> dict:
    """Everything the version holds, withdrawn and outside-scope records included."""
    risks = db.many(cursor, "SELECT * FROM risks WHERE version_id = %s ORDER BY id", version["id"])
    measures = db.many(
        cursor,
        "SELECT m.* FROM measures m JOIN risks r ON r.id = m.risk_id WHERE r.version_id = %s ORDER BY m.id",
        version["id"],
    )
    tests = db.many(
        cursor,
        "SELECT t.*, s.metric AS old_metric, s.comparator AS old_comparator, s.threshold AS old_threshold "
        "FROM tests t JOIN risks r ON r.id = t.risk_id LEFT JOIN tests s ON s.id = t.copied_from_id "
        "WHERE r.version_id = %s ORDER BY t.id",
        version["id"],
    )
    # Latest run time last; equal run times keep recording order. The last one decides.
    runs = db.many(
        cursor,
        "SELECT u.* FROM runs u JOIN tests t ON t.id = u.test_id JOIN risks r ON r.id = t.risk_id "
        "WHERE r.version_id = %s ORDER BY u.run_at, u.id",
        version["id"],
    )
    incidents = db.many(cursor, "SELECT * FROM incidents WHERE version_id = %s ORDER BY id", version["id"])

    for row in (*risks, *measures, *tests, *runs):
        del row["company_id"]

    runs_of, measures_of, tests_of = defaultdict(list), defaultdict(list), defaultdict(list)
    for run in runs:
        runs_of[run.pop("test_id")].append(sent(run))
    for measure in measures:
        measures_of[measure.pop("risk_id")].append(measure)
    for test in tests:
        old = {name: test.pop(f"old_{name}") for name in PASS_MARK}
        results = [{**run, "passed": passes(test, run["value"])} for run in runs_of[test["id"]]]
        tests_of[test.pop("risk_id")].append({
            **test,
            "previous_pass_mark": old if test["copied_from_id"] else None,
            "runs": results,
            "passed": results[-1]["passed"] if results else None,
        })
    for risk in risks:
        del risk["version_id"]
        risk["measures"], risk["tests"] = measures_of[risk["id"]], tests_of[risk["id"]]

    return plain({
        "reason": version["reason"],
        **{name: version[name] for name in TEXT_FIELDS},
        "text_changed_by": version["text_changed_by"],
        "risks": risks,
        "incidents": [incident(row) for row in incidents],
    })


def fingerprint(version, content) -> str:
    return digest({"system_id": version["system_id"], "number": version["number"], "content": content})


def gaps(version_id, content) -> list[dict]:
    """What is still missing. Completeness only: nothing here judges whether a risk is acceptable."""
    found = []

    def gap(code, paragraph, message, kind="version", record_id=version_id):
        record = {"type": kind, "id": record_id}
        found.append({"code": code, "paragraph": paragraph, "message": message, "record": record})

    def live(records):
        return [record for record in records if record["withdrawn_reason"] is None]

    risks = [risk for risk in live(content["risks"]) if risk["outside_scope_reason"] is None]

    if not any(risk["source"] == "intended_use" for risk in risks):
        gap("no_intended_use_risk", "9(2)(a)", "No risk from the intended use is recorded.")
    if not content["misuse_note"]:
        gap("misuse_note_empty", "9(2)(b)", "The note on reasonably foreseeable misuse is empty.")
    if not content["interaction_note"]:
        gap("interaction_note_empty", "9(4)", "The note on interaction with the other requirements is empty.")
    if not content["deployer_note"]:
        gap("deployer_note_empty", "9(5)",
            "The note on the deployer's knowledge and training and the context of use is empty.")
    if not content["vulnerable_note"]:
        gap("vulnerable_groups_note_empty", "9(9)",
            "The note on persons under 18 and other vulnerable groups is empty.")
    if content["reason"] in ("post_market_data", "incident") and not content["post_market_note"]:
        gap("post_market_note_empty", "9(2)(c)",
            "The note on what the post-market data or the incident showed is empty.")
    if not any(test["runs"] for risk in risks for test in live(risk["tests"])):
        gap("no_test_run", "9(6)", "No test of a risk in scope has a result.")

    for risk in risks:
        about = ("risk", risk["id"])
        if risk["severity"] is None or risk["likelihood"] is None:
            gap("risk_not_estimated", "9(2)(b)", "This risk lacks a severity or a likelihood.", *about)
        measures = live(risk["measures"])
        if not measures:
            gap("no_measure", "9(2)(d)", "This risk has no measure.", *about)
        for measure in measures:
            if measure["status"] == "planned":
                gap("measure_planned", "9(5)", "This measure is still planned.", "measure", measure["id"])
        if risk["residual_severity"] is None or risk["residual_likelihood"] is None or not risk["rationale"]:
            gap("residual_incomplete", "9(5)",
                "This risk lacks a residual severity, a residual likelihood or a rationale.", *about)
        if risk["residual_acceptable"] is not True:
            gap("residual_not_acceptable", "9(5)", "The residual risk is not marked acceptable.", *about)
        for test in live(risk["tests"]):
            if not test["runs"]:
                gap("test_without_run", "9(8)", "This test has no result.", "test", test["id"])
            elif not test["passed"]:
                gap("test_failed", "9(6)", "The latest run of this test does not meet its pass mark.",
                    "test", test["id"])
    return found


def earlier_runs(cursor, version) -> list[dict]:
    """Value, evidence and version number of every run in an earlier version, by version number."""
    return db.many(
        cursor,
        "SELECT u.value, u.evidence, v.number FROM runs u JOIN tests t ON t.id = u.test_id "
        "JOIN risks r ON r.id = t.risk_id JOIN versions v ON v.id = r.version_id "
        "WHERE v.system_id = %s AND v.number < %s ORDER BY v.number",
        version["system_id"], version["number"],
    )


def runs_before(version, versions) -> list[dict]:
    """The same, from the system's versions with their content, as the history check is given them.
    A version's content holds every run of every test of every risk, withdrawn ones included."""
    earlier = sorted((other for other in versions if other["number"] < version["number"]),
                     key=lambda other: other["number"])
    return [{"value": run["value"], "evidence": run["evidence"], "number": other["number"]}
            for other in earlier for risk in other["content"]["risks"] for test in risk["tests"]
            for run in test["runs"]]


def earlier_results(runs) -> dict:
    """(value, evidence ignoring case) of every run in an earlier version: the latest such version."""
    return {(run["value"], run["evidence"].casefold()): run["number"] for run in runs}


def set_aside(cursor, version, content) -> list[dict]:
    """What the version has put aside or reused, read from the database."""
    return put_aside(version, content, earlier_runs(cursor, version))


def put_aside(version, content, runs) -> list[dict]:
    """What the version has put aside or reused. The approver accepts each one, with a reason.

    `runs` are those of the earlier versions, as `earlier_runs` or `runs_before` give them.
    """
    earlier = earlier_results(runs)
    found = []

    def item(kind, record, **says):
        found.append({"kind": kind, "id": record["id"], **says})

    for risk in content["risks"]:
        if risk["withdrawn_reason"] is not None:
            item("withdrawn_risk", risk, hazard=risk["hazard"], reason=risk["withdrawn_reason"])
        elif risk["outside_scope_reason"] is not None:
            item("outside_scope_risk", risk, hazard=risk["hazard"], reason=risk["outside_scope_reason"])
        for measure in risk["measures"]:
            if measure["withdrawn_reason"] is not None:
                item("withdrawn_measure", measure,
                     description=measure["description"], reason=measure["withdrawn_reason"])
        new_tests = [  # added in this version, not copied, and live
            {"id": test["id"], "metric": test["metric"], "pass_mark": {name: test[name] for name in PASS_MARK}}
            for test in risk["tests"] if test["copied_from_id"] is None and test["withdrawn_reason"] is None
        ]
        for test in risk["tests"]:
            mark = {name: test[name] for name in PASS_MARK}
            about = {"metric": test["metric"], "pass_mark": mark}
            changed = test["previous_pass_mark"] not in (None, mark)  # None: it was not copied
            if changed:
                about["previous_pass_mark"] = test["previous_pass_mark"]
            if test["withdrawn_reason"] is not None:
                item("withdrawn_test", test, **about, new_tests_of_the_risk=new_tests,
                     reason=test["withdrawn_reason"])
            elif changed:  # a test is always copied from the version just before
                item("changed_pass_mark", test, **about,
                     why=f"The pass mark differs from version {version['number'] - 1}'s.")
            for run in test["runs"]:
                about = {"metric": test["metric"], "pass_mark": mark,
                         **{name: run[name] for name in ("value", "run_at", "evidence")}}
                if not run["passed"]:
                    why = ("The risk was withdrawn." if risk["withdrawn_reason"] is not None
                           else "The test was withdrawn." if test["withdrawn_reason"] is not None
                           else "The risk was marked outside Article 9 scope."
                           if risk["outside_scope_reason"] is not None
                           else "A later run replaced it." if run is not test["runs"][-1]
                           else None)  # it decides a live test in scope: a gap, not set aside
                    if why:
                        item("failed_run", run, **about, why=why)
                number = earlier.get((run["value"], run["evidence"].casefold()))
                if number:
                    item("repeated_run", run, **about,
                         why=f"Same value and evidence as a result in version {number}.")
    return found
