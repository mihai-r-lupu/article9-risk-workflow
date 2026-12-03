# Article 9 risk management: a backend slice

A small service that records the risk management of a high-risk AI system as numbered
assessment versions, with sign-off by a second person and a tamper-evident history.
Python 3.12, FastAPI, PostgreSQL.

How I know it works, what comes next, and how it was made: [NOTES.md](NOTES.md).

The law it follows is Article 9 of Regulation (EU) 2024/1689. Regulation (EU) 2026/1744 did
not amend Article 9. It moved the high-risk obligations to 2 December 2027 (Annex III) and
2 August 2028 (Annex I).

## What it does

- You record an AI system. Version 1 opens as a draft.
- People sign in with their own accounts. An admin creates and disables them; accounts are never deleted.
- On each AI system a person is a writer or an approver, never both. An admin records systems and gives the roles.
- A draft holds the intended purpose, five notes, and risks. A risk holds measures and tests.
  A test holds a pass mark and its runs.
- A draft can be submitted only when its list of gaps is empty.
- Someone who did not work on the version approves it, quoting the fingerprint of what they read.
- A later review opens a new version, copied from the approved one. Test runs are not copied.
- Every change to a system's records is written to a hash-chained history that can be checked.
- A monitoring tool sends test results and incidents with a key of its own. A failing result or an incident opens a new version, or goes into the one being worked on.
- Every approval answer carries a signed receipt of the system's history. Kept outside the service, it lets a checker show later that the history was not rewritten up to that point.

States: `draft → in_review → approved → superseded`, and `in_review → draft` when changes are
requested.

## Run it

With Docker:

```sh
docker compose up -d --wait          # PostgreSQL 16; schema.sql is applied on first start
python3.12 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
# once: the service's own login, which the database's rules bind
docker compose exec db psql -U art9 -c "CREATE ROLE art9_app LOGIN PASSWORD 'art9app' IN ROLE art9_service"
export DATABASE_URL=postgresql://art9_app:art9app@localhost:5432/art9
python -m app.receipt_key --name art9.example.com --file "$HOME/art9-receipt.key"  # once
export RECEIPT_KEY_FILE="$HOME/art9-receipt.key"
uvicorn app.main:app --no-proxy-headers
```

If `docker compose up` fails because port 5432 is in use (Docker says "ports are not available",
"address already in use" or "port is already allocated"), something on your machine already uses it,
often a PostgreSQL of your own. Run `export ART9_DB_PORT=55432` first, then use `localhost:55432`
instead of `localhost:5432` in `DATABASE_URL` and `OWNER_DATABASE_URL`.

The key command prints the service's public key. Keep a copy: the checker uses it.

With your own PostgreSQL: create an empty database, and set `OWNER_DATABASE_URL` to it as a user
who may create roles. That user will own the tables.

```sh
psql "$OWNER_DATABASE_URL" -f schema.sql
psql "$OWNER_DATABASE_URL" -c "CREATE ROLE art9_app LOGIN PASSWORD 'art9app' IN ROLE art9_service"
```

Set `DATABASE_URL` to the same database as `art9_app`, then install and start as above.

In a second terminal, activate the same virtual environment and set `OWNER_DATABASE_URL`, the
connection of the tables' owner, which only this command uses.
Then create the company and its first admin; the command prints a one-time setup code.

```sh
export OWNER_DATABASE_URL=postgresql://art9:art9@localhost:5432/art9   # with Docker
python -m app.first_admin --company Acme --email alice@example.com --name Alice
```

Choose the admin's password with that code, sign in, and send the token with every other request.

```sh
CODE=PASTE_THE_SETUP_CODE_HERE
curl -s http://127.0.0.1:8000/accounts/setup -H 'Content-Type: application/json' \
  -d '{"email": "alice@example.com", "setup_code": "'"$CODE"'", "password": "a long passphrase of your own"}'
TOKEN=$(curl -s http://127.0.0.1:8000/sign-in -H 'Content-Type: application/json' \
  -d '{"email": "alice@example.com", "password": "a long passphrase of your own"}' \
  | python3 -c 'import json, sys; print(json.load(sys.stdin)["token"])')
curl -s http://127.0.0.1:8000/systems -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"name": "CV ranking", "intended_purpose": "Rank job applications"}'
```

The answer carries version 1, with its list of gaps. Nobody can work on it yet: an admin gives
each person a role on the system, and nobody can give themselves one. Create two more accounts
with `POST /accounts`; each person chooses a password with their own setup code. Then give one
of them the writer role and the other the approver role with `POST /systems/{id}/roles`. The
writer fills in the draft and submits it, and the approver signs it off. Interactive
documentation: <http://127.0.0.1:8000/docs>.

To check the CV ranking system's history offline, sign in again (a token ends an hour after its last
use), save its receipt and its exported history, then run the checker with the public key the key
command printed.

```sh
KEY=PASTE_THE_PUBLIC_KEY_HERE
TOKEN=$(curl -s http://127.0.0.1:8000/sign-in -H 'Content-Type: application/json' \
  -d '{"email": "alice@example.com", "password": "a long passphrase of your own"}' \
  | python3 -c 'import json, sys; print(json.load(sys.stdin)["token"])')
SYSTEM=$(curl -s http://127.0.0.1:8000/systems -H "Authorization: Bearer $TOKEN" \
  | python3 -c 'import json, sys; print(next(s["id"] for s in json.load(sys.stdin) if s["name"] == "CV ranking"))')
curl -s http://127.0.0.1:8000/systems/$SYSTEM/receipt -H "Authorization: Bearer $TOKEN" > receipt.json
curl -s http://127.0.0.1:8000/systems/$SYSTEM/export -H "Authorization: Bearer $TOKEN" > history.json
python -m app.check_receipt --key "$KEY" --receipt receipt.json --history history.json
```

## Tests

```sh
pip install -r requirements-dev.txt
pytest
```

The tests run against a real PostgreSQL. With `DATABASE_URL` set they use that server: each
test creates a schema of its own and drops it afterwards. Without it they start one from the
`pixeltable-pgserver` package (tried on Linux x86_64 only).
With `DATABASE_URL` set, it must be a superuser (the Docker database's own user is); the tests'
own login role stays behind.

## Endpoints

| Method and path | What it does |
|---|---|
| `POST /sign-in` | Sign in (`email`, `password`); returns a token |
| `POST /sign-out` | End this token |
| `POST /accounts/setup` | Choose your first password with a setup code (`email`, `setup_code`, `password`) |
| `GET /me` | Your account |
| `POST /me/password` | Change your password (`current_password`, `new_password`); returns a new token |
| `GET /accounts` | The accounts of your company |
| `POST /accounts` | Admin: create an account (`email`, `name`, `admin`); returns its setup code |
| `POST /accounts/{id}/setup-code` | Admin: a new setup code, for an account with no password yet |
| `POST /accounts/{id}/disable` | Admin: disable an account |
| `GET /systems` | Every system of your company, with its versions and their states |
| `POST /systems` | Admin: record a system (`name`, `intended_purpose`) and open version 1 |
| `GET /systems/{id}/roles` | Who holds which role on a system |
| `POST /systems/{id}/roles` | Admin: give a person a role on a system (`account_id`, `role`: `writer` or `approver`) |
| `POST /systems/{id}/roles/{account_id}/remove` | Admin: remove a person's role on a system |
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
| `GET /reviews/due` | Open versions a monitoring key opened, then approved versions whose next review date is today or earlier (UTC) |
| `GET /systems/{id}/events` | The history of a system |
| `GET /systems/{id}/history/verify` | Check the history and the signed-off versions |
| `POST /systems/{id}/monitoring-keys` | Admin: a key for a monitoring tool (`name`, `days`); returns the key, shown once |
| `GET /systems/{id}/monitoring-keys` | The system's monitoring keys, never the keys themselves |
| `POST /monitoring-keys/{id}/revoke` | Admin: revoke a key |
| `POST /monitoring/results` | With a monitoring key: send a result (`test`, `value`, `measured_at`, `result_id`) |
| `POST /monitoring/incidents` | With a monitoring key: report an incident (`summary`, `incident_id`) |
| `GET /systems/{id}/receipt` | A signed receipt of the system's history as it is now |
| `GET /systems/{id}/export` | The system's history and versions, for the checker |
| `GET /receipt-keys` | Every public key that has signed receipts, and the one in use |

Every refusal has the shape `{"code": …, "message": …}`; a refused submit or approval for
incompleteness also lists `gaps`, and a refused approval for set-aside items lists `missing`.
Statuses: 400 the body cannot be read, 401 not signed in, or a failed sign-in or setup,
403 not allowed for you (an admin's action, a role you do not hold on this system, the approver
worked on the version, or a wrong current password), 404 unknown record, 409 not allowed as things stand, 422 invalid input,
429 too many failed sign-ins.

## Rules

Each rule either quotes the words of Article 9 it serves, or says that it is our own choice.
"Live" means not withdrawn. "In scope" means not marked outside Article 9 scope.

### Accounts and sign-in

Article 9 does not require any of this; a service that several people use does.

- Each person signs in with their own account: an email and a password. The password is stored
  only as an Argon2id hash.
- An admin creates an account and gets a setup code for it, valid for 7 days and usable once. The
  person uses it to choose their own password. An admin can issue a new code to an account that
  has not chosen a password yet and is not disabled.
- A password has at least 8 characters, any characters, and is kept exactly as typed. Passwords
  on a list of at least 3,000 common ones are refused.
- Signing in returns a token. It ends an hour after its last use, ten hours after sign-in, at
  sign-out, at a new sign-in sent with it, or when the account is disabled. An account may be
  signed in several times at once.
- A failed sign-in gets the same answer, and takes as long, whether or not the account exists.
- After 5 failed sign-ins for one email from one address within 15 minutes, that address must
  wait to try that email again. After 20 failed sign-ins from one address within 15 minutes, for
  any emails, that address must wait. Someone signing in from another address is not affected, so
  nobody can lock the owner out from elsewhere. A wrong current password, when changing a
  password, counts the same way.
- Changing a password ends every sign-in of the account and returns a new token.
- Accounts are disabled, never deleted, so every approval keeps its approver. Nobody can disable
  their own account, and disables run one at a time, so a company always keeps an admin.
- The history records who acted, an account or a monitoring key, and its name at the time, for
  every change to a system's records. Creating or disabling accounts, creating or revoking
  monitoring keys, and changing passwords are not in it. The approval rule compares accounts, not
  names: two people called Bob are two people.

### Roles on each AI system

Article 9 does not require roles. Keeping the people who write an assessment apart from the people
who sign it off is our design choice.

- An admin records each AI system and gives people a role on it: writer or approver. Nobody can
  give themselves a role, admins included.
- A writer opens versions, changes drafts, records test runs and submits. An approver sends a
  version back or approves it. Every signed-in account can read every system of its company;
  reading needs no role.
- On one system a person is a writer or an approver, never both, and never one after having acted
  as the other. Someone who has written anything on a system can never become its approver.
  Someone who has approved or sent back a version can never become its writer. A role given by
  mistake can be changed while the person has not used it.
- The admin who records a system writes its intended purpose, so that admin can never be its
  approver.
- Each request is checked against the roles at that moment: a removed role stops working at once.
  A refusal names the role that is missing.
- Each role given, changed or removed is an event in the system's history: who did it, for whom,
  and the role before and after.
- The history check confirms that each role change was allowed when it was made, and that each
  approval came from someone who held the approver role at that moment.
- The rule that nobody approves a version they worked on stays, as a second guard.

### Customers kept apart

- Each company's data is kept apart by the database itself, not only by the service's code. Every
  record carries its company, and the database refuses a link between two companies' records. Ids
  kept inside a record's data are not links, so the database does not check them. Where they name
  a person, such as who last wrote a text or who was given a role, the service writes only
  accounts of the same company.
- The service connects as a restricted database user. It cannot skip these rules, owns no table,
  and cannot delete anything or change the history.
- The company always comes from the signed-in account or the monitoring key, never from anything a
  request says. Another company's system, version or account answers 404, exactly like one that
  does not exist.
- The operator creates each company and its first admin with the command above, run once per
  company.
- The history's hash covers the company, so a system's history moved to another company is
  reported by the history check.
- The whole test suite runs the service as the restricted user, so every request in the tests goes
  through these rules; the tests' own SQL runs as the owner. One test fails if any table of a
  company's data lacks its rule, if any link could join two companies, or if the service's user
  could skip the rules, delete a row or change the history.
- The service refuses to start if its database login, or a role it can act as, could see past
  these rules: a superuser, a role that can skip row security, or the tables' owner. It checks when
  it starts, not afterwards.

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

### Monitoring tools

A monitoring tool sends results and incidents with a key of its own. 9(2)(c):
"the evaluation of other risks possibly arising, based on the analysis of data gathered from the post-market monitoring system referred to in Article 72"

- An admin creates a key for one AI system. It is shown once, stored only as a hash, ends after
  the number of days chosen (1 to 365) and can be revoked. Any signed-in account of the company
  can list a system's keys.
- A key is not an account. It can only send results and incidents for its own system: it cannot
  read, edit, submit, approve or accept anything, and it never counts as someone who worked on a
  version. The sending routes answer 401 when the key is missing, unknown, expired or revoked.
- A result names its test by the test's id in any version of the system; the test's copy in a
  later version answers to the same id. It gives the value, when the tool measured it, and the
  tool's own id for the result.
- When the newest version is approved and none is open, a passing result is kept in the history
  only, and a failing one opens a new version for post-market data with the result in it. When a
  draft is open, the result is added to it. When a version is in review, it goes back to draft
  first, so the approver reads the result before signing.
- An incident opens a new version for an incident, or is added to the version being worked on; a
  version in review goes back to draft first. The approval's fingerprint covers the version's
  incidents. Our design choice, not required by Article 9.
- A result follows the rules of a typed run (see "Pass marks and runs"). When the newest version
  is approved and none is open, it must be dated after that approval. A result for a test that
  was withdrawn, or whose risk was withdrawn, is refused.
- A failing result refused only because it was measured before the newest approval is still kept
  in the history, so a failure the approver could not have seen is on record.
  Our design choice, not required by Article 9.
- Sent again with the same id and the same contents, a result or an incident gets the same
  answer and adds nothing. Sent again with the same id and other contents, it is refused: the
  first one stands, and the attempt is kept in the history. Our design choice, not required by
  Article 9.
- Every run shows who recorded it: the account that typed it, or the key that sent it, with the
  time it was measured and the time the service received it.
- A version opened by a key is on the list of reviews due until it is approved.

Continuing from "Run it": sign in again as the admin (a token ends an hour after its last use),
create a key for the "CV ranking" system, then report an incident with it.

```sh
TOKEN=$(curl -s http://127.0.0.1:8000/sign-in -H 'Content-Type: application/json' \
  -d '{"email": "alice@example.com", "password": "a long passphrase of your own"}' \
  | python3 -c 'import json, sys; print(json.load(sys.stdin)["token"])')
SYSTEM=$(curl -s http://127.0.0.1:8000/systems -H "Authorization: Bearer $TOKEN" \
  | python3 -c 'import json, sys; print(next(s["id"] for s in json.load(sys.stdin) if s["name"] == "CV ranking"))')
KEY=$(curl -s http://127.0.0.1:8000/systems/$SYSTEM/monitoring-keys -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"name": "bias monitor", "days": 30}' \
  | python3 -c 'import json, sys; print(json.load(sys.stdin)["key"])')
curl -s http://127.0.0.1:8000/monitoring/incidents -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
  -d '{"summary": "Complaints from rejected applicants doubled this week.", "incident_id": "ticket-1"}'
```

The answer says `opened_version` and names version 2: version 1 was signed off in "Run it", so the
incident opens a new draft. Sent before the sign-off, it says `added` if version 1 is a draft, or
`sent_back_and_added` if it is in review, which sends version 1 back to draft.

### Receipts

Our design choice, not required by Article 9.

- A receipt is a short text the service signs. It names the service, the company, the system, how many entries the system's history has and the hash of the last one, with the time. The signature is Ed25519, in the signed-note format (c2sp.org/signed-note) that Go's module checksum database uses.
- Every approval answer carries a receipt that includes the approval. A receipt can also be asked for at any time. Asking for one adds nothing to the history.
- The service signs with a key kept in a file, never in the database. It lists every key that has signed a receipt, so a receipt stays checkable after the key changes. To change the key, make a new one with the key command, point `RECEIPT_KEY_FILE` at it and restart.
- Keep each receipt, and the public key, outside the service. Save the key when you start using the service, not when you check.
- When the service's key changes, save the new public key then. `GET /receipt-keys` lists it.
- To keep an approval's receipt, save the approval's whole answer: the checker reads the receipt inside it. A receipt saved as text works too, with Windows or Unix line ends.
- To check, export the history and run the checker on your own computer with this repository's code. It needs no database and no network. It checks the signature with the key you saved, and that the receipt names that key's service and the history's system and company. The history must have at least as many entries as the receipt counts, with the same hash at that entry. Then it runs the service's own history check on the export: every entry recomputed from the first, each version's states replayed, and each signed-off version held to the sign-off rules.

## Limits

- Completeness is not compliance. The list of gaps is our reading of Article 9 and needs a legal expert's confirmation.
- An admin who creates an account sees its setup code and could use it first, then act in the person's name. The person would find they cannot choose a password. Invitations sent by email are not built.
- A forgotten password cannot be reset yet, by email or by an admin. A disabled account cannot be enabled again, and its email cannot be used for a new one.
- Roles are fixed: writer and approver on each system. There are no custom roles, no viewer role (every account reads every system of its company) and no approval in several steps.
- The sign-in limit counts the address that connects to the service. Behind a proxy every sign-in comes from the proxy's address, and the limit then holds for everyone at once. Behind a proxy you trust, start uvicorn without `--no-proxy-headers` and with `--forwarded-allow-ips` set to the proxy's address.
- Someone with many addresses gets 5 tries per email from each, every 15 minutes. Everyone behind one shared address shares its limit.
- There is no second sign-in factor.
- Customers share one database. A separate database per customer, for those who need it, is not built. The database's owner and superusers are not bound by the rules.
- Record numbers are shared by all companies, so a company could estimate others' volume from the gaps between its own numbers.
- The list of signing keys is the same for every company, so it shows when the service first signed a receipt for any of them.
- An email can belong to only one account in the whole service. An admin who tries to create an account with an email another company uses learns that it is taken.
- The history check detects an edited or removed event. On its own it may not detect the newest events being removed, or someone with database administrator rights rewriting the history from any point onward with new hashes. With a receipt, the checker detects such a removal or rewrite of anything up to the receipt's last entry; after it, it does not. Neither detects someone who can write to the database adding false events that follow the rules after the receipt's last entry, or changing a version's content, including who it says last wrote each text and record, before it is approved.
- The service signs the history it holds when asked, even one already rewritten. A receipt shows what the service held at that moment.
- The service could show different customers different histories. Nothing outside it, such as a public log or a witness, would notice.
- Whoever can read the signing key file can sign receipts for any history. Keep it where the database's administrators cannot read it.
- The time on a receipt is the service's own clock; no outside time-stamp proves it.
- The hashes are computed over Python's JSON text of each entry, so the checker is written in Python and uses this repository's code.
- The service cannot know whether a result was already known when a pass mark was typed.
- Article 9(8) speaks of prior defined metrics and probabilistic thresholds. The service stores one number and a direction; it does not check that the number is a suitable threshold.
- A version opened by mistake cannot be discarded. Until it is completed and approved, no other version can be opened.
- A result counts as repeated only when its value and evidence reference both match one in an earlier version. A changed number or a renamed report is not noticed.
- The service checks that each set-aside item has a reason, not that the reason is sound.
- The history check holds every signed-off version to the sign-off rules as they are today. A later change to those rules can flag an older approval.
- A withdrawn test is linked only to tests added to the same risk. A risk withdrawn and added again is listed, but not linked.
- The history check cannot confirm that a role was given by an admin, or to an account that was not disabled: neither is in the history.
- Anyone holding a monitoring key can send results for its system until it expires or is revoked. Requests are not signed, and how often a tool calls is not limited.
- A result measured before the newest approval but received after it is refused, as a typed run would be. A failing one that meets every other rule is kept in the history, but it opens no version: the tool has to measure again for it to count.
- A tool that sends a new result or incident while a version is in review sends it back each time, so the approval has to come between two sends.
- A version opened by a wrong result cannot be discarded. A person records a later run, and the approver accepts the failed one with a reason.
- An incident added to a version opened for another reason adds no gap. The approver sees it in the version.
- Who created or revoked a monitoring key is kept with the key, not in the tamper-evident history.
- Nobody is alerted. A version opened by monitoring shows on the list of reviews due.
