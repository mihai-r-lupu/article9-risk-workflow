"""Request bodies, and the refusal bodies shown in /docs.

In requests, unknown fields are refused and text is trimmed. In the *Patch models a field
left out is left alone. `None` is accepted only where the type says so, so a required value
cannot be cleared by sending null.
"""

from datetime import date
from typing import Annotated, Literal

from pydantic import AfterValidator, AwareDatetime, BaseModel, ConfigDict, Field, StrictBool

Required = Annotated[str, Field(min_length=1)]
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


class NewSystem(Body):
    name: Required
    intended_purpose: Required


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


# --- Refusal bodies ----------------------------------------------------------------------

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
