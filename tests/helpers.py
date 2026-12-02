"""What a risk team does, spelled as HTTP requests."""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)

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


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def shifted(timestamp: str, **delta) -> str:
    return (datetime.fromisoformat(timestamp) + timedelta(**delta)).isoformat()


def tomorrow() -> str:
    return (datetime.now(timezone.utc).date() + timedelta(days=1)).isoformat()


# --- Requests ----------------------------------------------------------------------------

def send(method, url, actor=None, body=None, **options):
    headers = {} if actor is None else {"X-Actor": actor.encode()}
    return client.request(method, url, json=body, headers=headers, **options)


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


def add_run(test, actor="alice", value=0.9, run_at=None):
    body = {"value": value, "run_at": run_at or now(), "evidence": "evaluation report 7"}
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
    return call("GET", f"/versions/{version}")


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


def approve(version, actor="bob"):
    return call("POST", f"/versions/{version}/approve", actor, approval(version))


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
    return call("GET", f"/systems/{system}/history/verify")


def events(system):
    return call("GET", f"/systems/{system}/events")
