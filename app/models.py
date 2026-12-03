"""Request bodies, refusals, and the refusal bodies shown in /docs.

In requests, unknown fields are refused and text is trimmed, passwords excepted. In the *Patch
models a field left out is left alone. `None` is accepted only where the type says so, so a
required value cannot be cleared by sending null.
"""

from datetime import date
from typing import Annotated, Literal

from pydantic import (AfterValidator, AwareDatetime, BaseModel, ConfigDict, Field, StrictBool,
                      StringConstraints)


def has_at(email: str) -> str:
    if "@" not in email:
        raise ValueError("an email address contains @")
    return email


def writable_as_utf8(text: str) -> str:
    try:
        text.encode()
    except UnicodeError:
        raise ValueError("not text that can be written as UTF-8") from None
    return text


Required = Annotated[str, Field(min_length=1)]
Email = Annotated[str, AfterValidator(has_at)]
# A password is kept and checked exactly as typed: never trimmed. Text that is not trimmed is
# not looked at by pydantic either, so it is checked here before anything hashes it.
Secret = Annotated[str, StringConstraints(strip_whitespace=False), AfterValidator(writable_as_utf8)]
NewPassword = Annotated[Secret, Field(min_length=8, max_length=1024)]
Score = Annotated[int, Field(strict=True, ge=1, le=5)]
Number = Annotated[float, Field(strict=True, allow_inf_nan=False)]
Affects = Literal["health", "safety", "fundamental_rights"]
Source = Literal["intended_use", "foreseeable_misuse", "post_market"]
Kind = Literal["design", "control", "information"]
Status = Literal["planned", "implemented"]
Comparator = Literal[">=", "<="]
Articles = Annotated[
    list[Annotated[int, Field(strict=True, ge=10, le=15)]],
    AfterValidator(lambda numbers: sorted(set(numbers))),
]


class Body(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class NewAccount(Body):
    email: Email
    name: Required
    admin: StrictBool


class SignIn(Body):
    email: str
    password: Secret  # no length rule: a wrong password of any length is a failed sign-in


class Setup(Body):
    email: str
    setup_code: str
    password: NewPassword


class PasswordChange(Body):
    current_password: Secret
    new_password: NewPassword


class NewSystem(Body):
    name: Required
    intended_purpose: Required


class NewRole(Body):
    account_id: Annotated[int, Field(strict=True)]
    role: Literal["writer", "approver"]


class VersionPatch(Body):
    intended_purpose: Required = None
    misuse_note: str = None
    interaction_note: str = None
    deployer_note: str = None
    vulnerable_note: str = None
    post_market_note: str = None


class Reason(Body):
    reason: Required


class Reopen(Body):
    reason: Literal["scheduled_review", "substantial_modification", "post_market_data", "incident"]


class Acceptance(Body):
    kind: Required  # not a Literal: an unknown kind gets the "not on the list" refusal
    id: Annotated[int, Field(strict=True)]
    reason: Required


class Approval(Body):
    fingerprint: Required
    overall_residual_judgement: Required
    overall_residual_acceptable: StrictBool
    next_review_date: date
    accepted_set_aside: list[Acceptance] = []


class NewRisk(Body):
    hazard: Required
    affects: Affects
    source: Source
    severity: Score | None = None
    likelihood: Score | None = None
    residual_severity: Score | None = None
    residual_likelihood: Score | None = None
    residual_acceptable: StrictBool | None = None
    rationale: str = ""


class RiskPatch(Body):
    hazard: Required = None
    affects: Affects = None
    source: Source = None
    severity: Score | None = None
    likelihood: Score | None = None
    residual_severity: Score | None = None
    residual_likelihood: Score | None = None
    residual_acceptable: StrictBool | None = None
    rationale: str = None


class NewMeasure(Body):
    kind: Kind
    description: Required
    status: Status
    requirements: Articles = []


class MeasurePatch(Body):
    kind: Kind = None
    description: Required = None
    status: Status = None
    requirements: Articles = None


class NewTest(Body):
    metric: Required
    comparator: Comparator
    threshold: Number


class TestPatch(Body):
    metric: Required = None
    comparator: Comparator = None
    threshold: Number = None


class NewRun(Body):
    value: Number
    run_at: AwareDatetime
    evidence: Required


SentId = Annotated[str, Field(min_length=1, max_length=200)]  # the tool's own id; 200 fits the unique index


class NewKey(Body):
    name: Required
    days: Annotated[int, Field(strict=True, ge=1, le=365)]


class Result(Body):
    test: Annotated[int, Field(strict=True)]
    value: Number
    measured_at: AwareDatetime
    result_id: SentId


class Incident(Body):
    summary: Required
    incident_id: SentId


# --- Refusals ----------------------------------------------------------------------------

class Refused(Exception):
    def __init__(self, status, code, message, headers=None, **extra):
        self.status, self.headers, self.body = status, headers, {"code": code, "message": message, **extra}


def not_found(what):
    return Refused(404, "not_found", f"Unknown {what}.")


def refusals(*statuses, conflict=None):
    """What /docs shows for a route: each status it can refuse with, and the body then sent."""
    return {status: {"model": conflict if conflict and status == 409 else Problem} for status in statuses}


class Problem(BaseModel):
    code: str
    message: str


class RecordRef(BaseModel):
    type: str
    id: int


class Gap(BaseModel):
    code: str
    paragraph: str
    message: str
    record: RecordRef


class SetAsideRef(BaseModel):
    kind: str
    id: int


class SubmitConflict(Problem):
    gaps: list[Gap] | None = None  # with code "incomplete"


class ApproveConflict(SubmitConflict):
    missing: list[SetAsideRef] | None = None  # with code "set_aside_not_accepted"
