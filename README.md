# Article 9 risk management: a backend slice

A small service that records the risk management of a high-risk AI system as numbered
assessment versions, with sign-off by a second person and a tamper-evident history.
Python 3.12, FastAPI, PostgreSQL.

The law it follows is Article 9 of Regulation (EU) 2024/1689. Regulation (EU) 2026/1744 did
not amend Article 9. It moved the high-risk obligations to 2 December 2027 (Annex III) and
2 August 2028 (Annex I).

## What it does

- You record an AI system. Version 1 opens as a draft.
- A draft holds the intended purpose, five notes, and risks. A risk holds measures and tests.
  A test holds a pass mark and its runs.
- A draft can be submitted only when its list of gaps is empty.
- Someone who did not work on the version approves it, quoting the fingerprint of what they read.
- A later review opens a new version, copied from the approved one. Test runs are not copied.
- Every change is written to a hash-chained history that can be checked.

States: `draft → in_review → approved → superseded`, and `in_review → draft` when changes are
requested.

## Run it

With Docker:

```sh
docker compose up -d                 # PostgreSQL 16; schema.sql is applied on first start
python3.12 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
export DATABASE_URL=postgresql://art9:art9@localhost:5432/art9
uvicorn app.main:app
```

With your own PostgreSQL: create an empty database, set `DATABASE_URL` to it, run
`psql "$DATABASE_URL" -f schema.sql`, then install and start as above.

Interactive documentation: <http://127.0.0.1:8000/docs>. Every request that changes something
needs an `X-Actor` header with your name.

```sh
curl -s http://127.0.0.1:8000/systems -H 'X-Actor: alice' -H 'Content-Type: application/json' \
  -d '{"name": "CV ranking", "intended_purpose": "Rank job applications"}'
```

The answer carries version 1, with its list of gaps.

## Tests

```sh
pip install -r requirements-dev.txt
pytest
```

The tests run against a real PostgreSQL. With `DATABASE_URL` set they use that server: each
test creates a schema of its own and drops it afterwards. Without it they start one from the
`pixeltable-pgserver` package (tried on Linux x86_64 only).

## Endpoints

| Method and path | What it does |
|---|---|
| `GET /systems` | Every system with its versions and their states |
| `POST /systems` | Record a system (`name`, `intended_purpose`) and open version 1 |
| `POST /systems/{id}/versions` | Reopen: a new draft copied from the approved version (`reason`) |
| `GET /versions/{id}` | Content, state, gaps, set-aside items, approval and fingerprint |
| `PATCH /versions/{id}` | Change the intended purpose or a note (`intended_purpose`, `misuse_note`, `interaction_note`, `deployer_note`, `vulnerable_note`, `post_market_note`) |
| `POST /versions/{id}/submit` | `draft` to `in_review` |
| `POST /versions/{id}/request-changes` | `in_review` to `draft` (`reason`) |
| `POST /versions/{id}/approve` | `in_review` to `approved` (`fingerprint`, `overall_residual_judgement`, `overall_residual_acceptable`, `next_review_date`, `accepted_set_aside`) |
| `POST /versions/{id}/risks` | Add a risk (`hazard`, `affects`, `source`; optional `severity`, `likelihood`, `residual_severity`, `residual_likelihood`, `residual_acceptable`, `rationale`) |
| `PATCH /risks/{id}` | Change a risk |
| `POST /risks/{id}/withdraw` | Withdraw a risk (`reason`) |
| `POST /risks/{id}/outside-scope` | Mark a risk outside Article 9 scope (`reason`) |
| `POST /risks/{id}/in-scope` | Remove that mark |
| `POST /risks/{id}/measures` | Add a measure (`kind`, `description`, `status`; optional `requirements`) |
| `PATCH /measures/{id}` | Change a measure |
| `POST /measures/{id}/withdraw` | Withdraw a measure (`reason`) |
| `POST /risks/{id}/tests` | Add a test with its pass mark (`metric`, `comparator`, `threshold`) |
| `PATCH /tests/{id}` | Change the pass mark, before the first run only |
| `POST /tests/{id}/withdraw` | Withdraw a test (`reason`) |
| `POST /tests/{id}/runs` | Record a run (`value`, `run_at` with a time zone, `evidence`) |
| `GET /reviews/due` | Approved versions whose next review date is today or earlier (UTC) |
| `GET /systems/{id}/events` | The history of a system |
| `GET /systems/{id}/history/verify` | Check the history and the signed-off versions |

Every refusal has the shape `{"code": …, "message": …}`; a refused submit or approval for
incompleteness also lists `gaps`, and a refused approval for set-aside items lists `missing`.
Statuses: 400 the body is not UTF-8 text or is nested too deeply, 401 no name,
403 the approver worked on the version, 404 unknown record,
409 not allowed as things stand, 422 invalid input.

## Rules

Each rule either quotes the words of Article 9 it serves, or says that it is our own choice.
"Live" means not withdrawn. "In scope" means not marked outside Article 9 scope.

### Gaps that block submission

- `no_intended_use_risk`, 9(2)(a): at least one live, in-scope risk comes from the intended use.
  "the identification and analysis of the known and the reasonably foreseeable risks that the high-risk AI system can pose to health, safety or fundamental rights when the high-risk AI system is used in accordance with its intended purpose"
- `misuse_note_empty`, 9(2)(b): the note on reasonably foreseeable misuse is filled in.
  "under conditions of reasonably foreseeable misuse"
- `risk_not_estimated`, 9(2)(b): every live, in-scope risk has a severity and a likelihood.
  "the estimation and evaluation of the risks that may emerge"
- `post_market_note_empty`, 9(2)(c): a version opened for post-market data or an incident says
  what it showed.
  "the evaluation of other risks possibly arising, based on the analysis of data gathered from the post-market monitoring system referred to in Article 72"
  Asking the same after an incident: Our design choice, not required by Article 9.
- `no_measure`, 9(2)(d): every live, in-scope risk has a live measure.
  "the adoption of appropriate and targeted risk management measures designed to address the risks identified pursuant to point (a)"
  Those words name the risks of point (a). We ask for a measure whatever the source of the risk.
- `interaction_note_empty`, 9(4): the note on interaction with the other requirements is filled in.
  "due consideration to the effects and possible interaction resulting from the combined application of the requirements set out in this Section"
- `deployer_note_empty`, 9(5): the note on the deployer and the context of use is filled in.
  "due consideration shall be given to the technical knowledge, experience, education, the training to be expected by the deployer, and the presumable context in which the system is intended to be used"
- `measure_planned`, 9(5): no live measure of an in-scope risk is still only planned.
  "The risk management measures referred to in paragraph 2, point (d), shall be such that the relevant residual risk associated with each hazard, as well as the overall residual risk of the high-risk AI systems is judged to be acceptable."
  Our reading: a measure that is not in place yet cannot be what makes that risk acceptable.
- `residual_incomplete`, 9(5): the residual risk has a severity, a likelihood and a rationale.
  "the relevant residual risk associated with each hazard"
  Recording it in these three fields: Our design choice, not required by Article 9.
- `residual_not_acceptable`, 9(5): a person has marked the residual risk acceptable.
  "the relevant residual risk associated with each hazard, as well as the overall residual risk of the high-risk AI systems is judged to be acceptable"
- `vulnerable_groups_note_empty`, 9(9): the note on persons under 18 and other vulnerable groups
  is filled in.
  "whether in view of its intended purpose the high-risk AI system is likely to have an adverse impact on persons under the age of 18 and, as appropriate, other vulnerable groups"
- `no_test_run`, 9(6): at least one live test of a live, in-scope risk has a run.
  "High-risk AI systems shall be tested for the purpose of identifying the most appropriate and targeted risk management measures."
- `test_failed`, 9(6): the deciding run of every such test meets its pass mark.
  "Testing shall ensure that high-risk AI systems perform consistently for their intended purpose and that they are in compliance with the requirements set out in this Section."
- `test_without_run`, 9(8): every such test has a run.
  "The testing of high-risk AI systems shall be performed, as appropriate, at any time throughout the development process, and, in any event, prior to their being placed on the market or put into service."

### Pass marks and runs

- A test records its metric, direction and threshold with the server's time. A run dated before
  that time is refused, and the pass mark cannot change once the test has a run. Changing it
  before then restamps the time. 9(8):
  "Testing shall be carried out against prior defined metrics and probabilistic thresholds that are appropriate to the intended purpose of the high-risk AI system."
- The server computes pass or fail. Our design choice, not required by Article 9.
- A run dated more than 60 seconds ahead of the server is refused.
  Our design choice, not required by Article 9.
- Every run is kept. The one with the latest run time decides; with equal times, the one recorded
  last. Our design choice, not required by Article 9.
- On a test copied from an approved version, a run dated at or before that approval is refused.
  The date is the one the sender gives; the service cannot check that it is true.
  Our design choice, not required by Article 9.

### Records and marks

- A risk can be marked outside Article 9 scope, with a reason. It stays visible and is copied to
  later versions; its gaps do not apply. 9(3):
  "The risks referred to in this Article shall concern only those which may be reasonably mitigated or eliminated through the development or design of the high-risk AI system, or the provision of adequate technical information."
- Tests of such a risk do not count as testing the system.
  Our design choice, not required by Article 9.
- A risk, measure or test can be withdrawn, with a reason. It stays visible, counts for nothing,
  accepts no changes and is not copied. Nothing is deleted.
  Our design choice, not required by Article 9.
- Content changes only while its version is a draft.
  Our design choice, not required by Article 9.

### Sign-off, review and history

- The service checks that the assessment is complete. It never decides that a risk is
  acceptable; a person does. 9(5): "is judged to be acceptable"
- Approval needs a written overall judgement and the statement that the overall residual risk is
  acceptable. 9(5): "the overall residual risk of the high-risk AI systems is judged to be acceptable"
- Approval sets the next review date, and due reviews can be listed. 9(2): "regular systematic review and updating"
- A new version opens for a scheduled review (9(2): "a continuous iterative process planned and run throughout the entire lifecycle")
  or for post-market data (9(2)(c), quoted above).
- A new version can also open for a substantial modification or an incident.
  Our design choice, not required by Article 9.
- Nobody approves a version they opened, submitted or changed, or in which they were the last to
  write the purpose, a note or a record, even if that was in an earlier version.
  Our design choice, not required by Article 9.
- Approval quotes a fingerprint of the content the approver read, and is refused if the content
  has changed since. Our design choice, not required by Article 9.
- Each change writes one event, chained to the one before by its hash. The database refuses to
  update, delete or truncate events. Our design choice, not required by Article 9.
- A system has at most one approved version and at most one version being worked on.
  Our design choice, not required by Article 9.
- Before approving, the approver accepts, each with a reason, everything set aside in the
  version: withdrawn records, risks marked outside Article 9 scope, pass marks changed from the
  earlier version, failed results that no longer count, and results repeated from an earlier
  version. Our design choice, not required by Article 9.
- A withdrawn test's entry shows its pass mark and the live tests added to the same risk in
  that version, with theirs. Our design choice, not required by Article 9.
- The history check also replays the events: each version's state must be the one its events
  lead to, and each signed-off version must meet the sign-off rules.
  Our design choice, not required by Article 9.

## Limits

- Completeness is not compliance. The list of gaps is our reading of Article 9 and needs a legal expert's confirmation.
- Identity comes from a request header. Anyone can send any name, so this is not access control.
- There is no separation between customers' data.
- The history detects an edited or removed event. It may not detect the newest events being removed. It cannot detect someone with database administrator rights rewriting it from any point onward with new hashes, or someone who can write to the database adding false events that follow the rules, or changing a version's content, including who it says last wrote each text and record, before it is approved.
- The service cannot know whether a result was already known when a pass mark was typed.
- Article 9(8) speaks of prior defined metrics and probabilistic thresholds. The service stores one number and a direction; it does not check that the number is a suitable threshold.
- For text and records carried into a new version, the approval rule looks only at who changed each one last. If someone else later edits what you wrote, you may be able to approve it.
- A version opened by mistake cannot be discarded. Until it is completed and approved, no other version can be opened.
- A result counts as repeated only when its value and evidence reference both match one in an earlier version. A changed number or a renamed report is not noticed.
- The service checks that each set-aside item has a reason, not that the reason is sound.
- The history check holds every signed-off version to the sign-off rules as they are today. A later change to those rules can flag an older approval.
- A withdrawn test is linked only to tests added to the same risk. A risk withdrawn and added again is listed, but not linked.
