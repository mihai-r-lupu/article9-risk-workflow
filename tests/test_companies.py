"""Customers kept apart, checks 2 to 7: what the database itself keeps between two companies."""

import hashlib
import json
import os
import re
from datetime import timedelta

import psycopg
import pytest
from fastapi.routing import iter_route_contexts
from psycopg.conninfo import conninfo_to_dict
from psycopg.types.json import Jsonb

from app import accounts, db, sign_in as service_sign_in
from app.main import app
from helpers import (ACCOUNTS, MEASURE, NOTES, RISK, TEST, accepted, add_measure, add_risk, add_run, add_test,
                     bearer, broken, call, client, code_in, command, keyed, new_key, ready, result_body, rows,
                     run_body, send, send_incident, send_result, sign_in, submit, tomorrow)

COMPANY_TABLES = ("accounts", "tokens", "systems", "versions", "risks", "measures", "tests", "runs", "events",
                  "monitoring_keys", "incidents", "monitoring_sends")
SECRET = ("password_hash", "setup_code_hash", "digest")


class Secret(str):
    """A monitoring key pytest does not print."""

    def __repr__(self):
        return "'<hidden>'"


def veiled(row):
    """A row as a failure may show it: a change of a secret still shows, the secret does not."""
    return {name: hashlib.sha256(value.encode()).hexdigest()[:8] if name in SECRET and value else value
            for name, value in row.items()}


# --- Two companies -----------------------------------------------------------------------

def build(marker, threshold, value):
    """A company whose every name, text and test number is its own, with one system that holds every
    kind of record: an approved version 1, and an open draft 2 that an incident sent with the
    system's monitoring key opened, with a run typed by a person and one sent with the key."""
    admin, writer, approver = (f"{marker}-{who}" for who in ("admin", "writer", "approver"))
    said = command("--company", f"{marker} Ltd", "--email", f"{admin}@example.com", "--name", admin)[1]
    ACCOUNTS[admin] = ready(f"{admin}@example.com", code_in(said))
    for who in (writer, approver):
        made = call("POST", "/accounts", admin, {"email": f"{who}@example.com", "name": who, "admin": False})
        ACCOUNTS[who] = ready(made["email"], made["setup_code"], made["id"])

    system = call("POST", "/systems", admin,
                  {"name": f"{marker} system", "intended_purpose": f"{marker} purpose"})
    first = system["version"]["id"]
    for who, role in ((writer, "writer"), (approver, "approver")):  # the helpers' own admin is Acme's
        call("POST", f"/systems/{system['id']}/roles", admin, {"account_id": ACCOUNTS[who]["id"], "role": role})
    monitor = new_key(system["id"], f"{marker} monitor", admin=admin)
    monitor["key"] = Secret(monitor["key"])
    call("PATCH", f"/versions/{first}", writer, {name: f"{marker} {name}" for name in NOTES})
    risk = add_risk(first, writer, hazard=f"{marker} hazard", rationale=f"{marker} rationale")
    add_measure(risk, writer, description=f"{marker} measure")
    test = add_test(risk, writer, metric=f"{marker} metric", threshold=threshold)
    add_run(test, writer, value=value, evidence=f"{marker} evidence")
    dropped = add_measure(risk, writer, description=f"{marker} dropped measure")
    call("POST", f"/measures/{dropped}/withdraw", writer, {"reason": f"{marker} reason"})
    submit(first, writer)
    call("POST", f"/versions/{first}/approve", approver, {
        "fingerprint": call("GET", f"/versions/{first}", writer)["fingerprint"],
        "overall_residual_judgement": f"{marker} judgement", "overall_residual_acceptable": True,
        "next_review_date": tomorrow(),
        "accepted_set_aside": accepted(("withdrawn_measure", dropped), reason=f"{marker} acceptance")})
    incident = send_incident(monitor, f"{marker} incident", f"{marker} incident id")
    assert incident.status_code == 201, incident.text
    draft = incident.json()["version"]["id"]
    copied = call("GET", f"/versions/{draft}", writer)["content"]["risks"][0]
    add_run(copied["tests"][0]["id"], writer, value=value, evidence=f"{marker} second evidence")
    result = send_result(monitor, copied["tests"][0]["id"], value=value, result_id=f"{marker} result id")
    assert result.status_code == 201, result.text
    (company,), = rows(os.environ["OWNER_DATABASE_URL"], "SELECT company_id FROM accounts WHERE id = %s",
                       ACCOUNTS[admin]["id"])
    return {
        "marker": marker, "numbers": (str(threshold), str(value)), "admin": admin, "writer": writer,
        "approver": approver, "company": company, "account": ACCOUNTS[approver]["id"],
        "accounts": [ACCOUNTS[who]["id"] for who in (admin, writer, approver)], "system": system["id"],
        "approved": first, "version": draft, "risk": copied["id"], "measure": copied["measures"][0]["id"],
        "test": copied["tests"][0]["id"], "monitor": monitor, "key": monitor["id"],
    }


def two_companies():
    return build("canary-a", 0.3131313131, 0.4141414141), build("canary-b", 0.5252525252, 0.6262626262)


@pytest.fixture
def no_answer_crosses(monkeypatch):
    """Red if any answer to one company's account carries the other's names, emails, texts or numbers."""
    marks, monitors = {}, {}

    def scan(response):
        token = response.request.headers.get("Authorization", "").removeprefix("Bearer ")
        asker = monitors.get(token) or next(
            (name for name, account in ACCOUNTS.items() if account["token"] == token), None)
        if asker is None:
            return
        response.read()
        for marker, numbers in marks.items():
            if not asker.startswith(marker):
                found = [what for what in (marker, *numbers) if what in response.text]
                assert not found, f"{response.request.method} {response.request.url.path} as {asker} " \
                                  f"answered {response.status_code} with {found} of {marker}"

    monkeypatch.setitem(client.event_hooks, "response", [*client.event_hooks["response"], scan])
    def watch(*companies):
        marks.update({c["marker"]: c["numbers"] for c in companies})
        monitors.update({c["monitor"]["key"]: c["monitor"]["name"] for c in companies})

    return watch


# --- Check 2: the catalog ----------------------------------------------------------------

# What the service's login may do, table by table, whether the right is its own or the role's.
RIGHTS = {
    **dict.fromkeys(COMPANY_TABLES, {"SELECT", "INSERT", "UPDATE"}),
    "events": {"SELECT", "INSERT"},
    "companies": {"SELECT", "UPDATE"},
    "receipt_keys": {"SELECT", "INSERT"},
}
# A table the service may reach that needs no company rule, and why.
NO_COMPANY_DATA = {"receipt_keys": "the service's public signing keys: no company's data, read by all"}
LOOKUPS = {"token_account", "end_token", "sign_in_account", "setup_possible", "redeem_setup",
           "failures_of", "record_failure", "monitoring_key"}
RULE = "({} = (NULLIF(current_setting('app.company'::text, true), ''::text))::bigint)"


def catalog_faults(database):
    login = conninfo_to_dict(os.environ["DATABASE_URL"])["user"]
    faults = []

    def expect(seen, wanted, what):
        if seen != wanted:
            faults.append(f"{what}: {seen}, expected {wanted}")

    with psycopg.connect(database) as owner:
        def ask(query, *params):
            return owner.execute(query, params).fetchall()

        (schema, me), = ask("SELECT current_schema(), current_user")

        # What the login may do. The schema's relations are listed first: the privilege functions
        # raise on the wrong kind of relation, and PostgreSQL may call them before it filters.
        here = ("WITH here AS MATERIALIZED (SELECT oid, relname, relkind FROM pg_class "
                "WHERE relnamespace = current_schema()::regnamespace) ")
        held = {}
        for table, right in ask(
                here + "SELECT c.relname, p.p FROM here c, unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'DELETE', "
                "'TRUNCATE', 'REFERENCES', 'TRIGGER']) AS p(p) WHERE CASE WHEN c.relkind NOT IN "
                "('r', 'p', 'v', 'm', 'f') THEN false ELSE has_table_privilege(%s, c.oid, p.p) "
                "OR CASE WHEN p.p IN ('SELECT', 'INSERT', 'UPDATE', 'REFERENCES') "
                "THEN has_any_column_privilege(%s, c.oid, p.p) ELSE false END END", login, login):
            held.setdefault(table, set()).add(right)
        for table in sorted(set(held) | set(RIGHTS)):
            expect(sorted(held.get(table, ())), sorted(RIGHTS.get(table, ())), f"the login's rights on {table}")
        expect(ask(here + "SELECT relname FROM here WHERE CASE WHEN relkind = 'S' "
                   "THEN has_sequence_privilege(%s, oid, 'USAGE, SELECT, UPDATE') ELSE false END", login),
               [], "sequences the login may use")
        expect(ask("SELECT has_schema_privilege(%s, current_schema(), 'CREATE')", login), [(False,)],
               "the login may create objects")

        # Every table it can reach has the company rule, not forced.
        for table in sorted(set(held) - set(NO_COMPANY_DATA)):
            security = ask("SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE oid = %s::regclass", table)
            expect(security, [(True, False)], f"row security (on, forced) of {table}")
            policies = ask("SELECT permissive, roles::text, cmd, qual, with_check FROM pg_policies "
                           "WHERE schemaname = current_schema() AND tablename = %s", table)
            rule = RULE.format("id" if table == "companies" else "company_id")
            expect(policies, [("PERMISSIVE", "{public}", "ALL", rule, None)], f"the rules of {table}")

        # Every link between two records matches their companies.
        linked = set()
        for table, target, columns, targets in ask(
                "SELECT t.relname, f.relname, array_agg(a.attname::text ORDER BY k.n), "
                "array_agg(fa.attname::text ORDER BY k.n) FROM pg_constraint c "
                "JOIN pg_class t ON t.oid = c.conrelid JOIN pg_class f ON f.oid = c.confrelid "
                "CROSS JOIN LATERAL unnest(c.conkey, c.confkey) WITH ORDINALITY AS k(col, other, n) "
                "JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.col "
                "JOIN pg_attribute fa ON fa.attrelid = c.confrelid AND fa.attnum = k.other "
                "WHERE c.contype = 'f' AND t.relnamespace = current_schema()::regnamespace "
                "GROUP BY c.oid, t.relname, f.relname"):
            wanted = ("company_id", "id" if target == "companies" else "company_id")
            if wanted not in zip(columns, targets):
                faults.append(f"the link {table}({', '.join(columns)}) to {target} does not match the company")
            linked |= {(table, column) for column in columns}
        for column in ask(
                "SELECT table_name::text, column_name::text FROM information_schema.columns "
                "WHERE table_schema = current_schema() AND data_type = 'bigint' "
                "AND column_name NOT IN ('id', 'company_id') AND table_name IN (SELECT table_name "
                "FROM information_schema.columns WHERE table_schema = current_schema() "
                "AND column_name = 'company_id')"):
            if column not in linked:
                faults.append(f"{'.'.join(column)} names a record without a link the database checks")

        # The login itself: attributes are not inherited, so they are the login's own.
        expect(ask("SELECT rolsuper, rolbypassrls, rolcreaterole, rolcreatedb, rolreplication FROM pg_roles "
                   "WHERE rolname = %s", login), [(False,) * 5],
               "the login's superuser, bypass-row-security, create-role, create-database, replication")
        expect(ask("SELECT r.rolname::text FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.roleid "
                   "WHERE m.member = %s::regrole", login), [("art9_service",)], "roles the login is a member of")
        expect(ask("SELECT rolcanlogin, (SELECT count(*) FROM pg_auth_members WHERE member = r.oid) "
                   "FROM pg_roles r WHERE rolname = 'art9_service'"), [(False, 0)],
               "the service's role can log in, memberships of its own")
        expect(ask("SELECT count(*) FROM pg_shdepend WHERE refclassid = 'pg_authid'::regclass AND deptype = 'o' "
                   "AND refobjid IN (%s::regrole, 'art9_service'::regrole)", login), [(0,)],
               "objects the login or its role owns")

        # Of the functions here it may run the lookups, which run as the tables' owner.
        functions = ask("SELECT p.proname::text, has_function_privilege(%s, p.oid, 'EXECUTE'), p.prosecdef, "
                        "p.proconfig, pg_get_userbyid(p.proowner)::text FROM pg_proc p "
                        "WHERE p.pronamespace = current_schema()::regnamespace", login)
        expect(sorted(name for name, may, *_ in functions if may), sorted(LOOKUPS), "functions the login may run")
        for name, _, definer, settings, owned_by in functions:
            if name in LOOKUPS:
                expect((definer, settings, owned_by), (True, [f"search_path={schema}, pg_temp"], me),
                       f"{name}: runs as owner, search path, owner")
    return faults


def test_every_table_has_its_rule_and_the_service_cannot_get_round_it(database):
    """Red if a table lacks its rule, a link could join two companies, or the service's login could
    skip the rules, delete a row or change the history."""
    faults = catalog_faults(database)

    assert faults == [], "\n".join(faults)


# --- Check 3: through the service --------------------------------------------------------

UNKNOWN = 999999
# Every route that takes an id: what each id names, and a body its checks accept.
BY_ID = {
    ("POST", "/accounts/{account_id}/setup-code"): ("account", None),
    ("POST", "/accounts/{account_id}/disable"): ("account", None),
    ("POST", "/systems/{system_id}/versions"): ("system", {"reason": "incident"}),
    ("GET", "/systems/{system_id}/events"): ("system", None),
    ("GET", "/systems/{system_id}/history/verify"): ("system", None),
    ("GET", "/versions/{version_id}"): ("version", None),
    ("PATCH", "/versions/{version_id}"): ("version", {"misuse_note": "changed"}),
    ("POST", "/versions/{version_id}/submit"): ("version", None),
    ("POST", "/versions/{version_id}/request-changes"): ("version", {"reason": "changed"}),
    ("POST", "/versions/{version_id}/approve"): ("version", {
        "fingerprint": "x", "overall_residual_judgement": "x", "overall_residual_acceptable": True,
        "next_review_date": "2999-01-01"}),
    ("POST", "/versions/{version_id}/risks"): ("version", RISK),
    ("PATCH", "/risks/{risk_id}"): ("risk", {"hazard": "changed"}),
    ("POST", "/risks/{risk_id}/withdraw"): ("risk", {"reason": "changed"}),
    ("POST", "/risks/{risk_id}/outside-scope"): ("risk", {"reason": "changed"}),
    ("POST", "/risks/{risk_id}/in-scope"): ("risk", None),
    ("POST", "/risks/{risk_id}/measures"): ("risk", MEASURE),
    ("POST", "/risks/{risk_id}/tests"): ("risk", TEST),
    ("PATCH", "/measures/{measure_id}"): ("measure", {"description": "changed"}),
    ("POST", "/measures/{measure_id}/withdraw"): ("measure", {"reason": "changed"}),
    ("PATCH", "/tests/{test_id}"): ("test", {"threshold": 0.1}),
    ("POST", "/tests/{test_id}/withdraw"): ("test", {"reason": "changed"}),
    ("POST", "/tests/{test_id}/runs"): ("test", run_body()),
    ("GET", "/systems/{system_id}/roles"): ("system", None),
    ("POST", "/systems/{system_id}/roles"): ("system", {"account_id": UNKNOWN, "role": "writer"}),
    ("POST", "/systems/{system_id}/roles/{account_id}/remove"): (("system", "account"), None),
    ("GET", "/systems/{system_id}/monitoring-keys"): ("system", None),
    ("POST", "/systems/{system_id}/monitoring-keys"): ("system", {"name": "changed", "days": 30}),
    ("POST", "/monitoring-keys/{key_id}/revoke"): ("key", None),
    ("GET", "/systems/{system_id}/receipt"): ("system", None),
    ("GET", "/systems/{system_id}/export"): ("system", None),
}


def naming(company):
    """What a request might say to pass for the other company: a header and a query field."""
    return {"headers": {"X-Company": str(company["company"])}, "params": {"company_id": company["company"]}}


def stored(database):
    """Every row of every table the service may write, but for when a token was last used."""
    with psycopg.connect(database) as owner:
        return {table: sorted(json.dumps(veiled(row), sort_keys=True) for row, in
                              owner.execute(f"SELECT to_jsonb(t) - 'last_used_at' FROM {table} t"))
                for table in ("companies", "receipt_keys", *COMPANY_TABLES)}


def history_of(company):
    return call("GET", f"/systems/{company['system']}/history/verify", company["writer"])


def test_another_companys_record_answers_like_one_that_is_not_there(database, no_answer_crosses):
    """Red if any route by id reaches another company's record, or takes the company from the request."""
    taking_ids = {(method, route.path) for route in iter_route_contexts(app.routes)
                  for method in route.methods - {"HEAD"} if "{" in route.path}
    assert taking_ids == set(BY_ID), "a route that takes an id is missing here, or one listed is gone"
    ours, theirs = two_companies()
    no_answer_crosses(ours, theirs)
    their_history = history_of(theirs)
    assert their_history["ok"] is True, their_history
    before = stored(database)

    for (method, path), (kind, body) in BY_ID.items():
        kinds = kind if isinstance(kind, tuple) else (kind,)

        def ask(*ids):
            url = re.sub(r"\{[^}]+\}", lambda _, rest=iter(ids): str(next(rest)), path)
            response = send(method, url, ours["admin"], body, roles=False, **naming(theirs))
            return response.status_code, response.json() if response.content else None

        seen, unknown = ask(*(theirs[each] for each in kinds)), ask(*(UNKNOWN for _ in kinds))
        assert seen == unknown and seen[0] == 404, (
            f"{method} {path} with the other company's {kinds}: {seen}; with an unknown id: {unknown}")

    after = stored(database)
    assert after == before, "a refused request changed something"
    assert history_of(theirs) == their_history


@pytest.mark.parametrize("change", ["give", "remove"])
def test_a_role_is_never_given_to_or_taken_from_another_companys_account(database, no_answer_crosses, change):
    """Red if a role event can name another company's account: it is kept in the event's data, which
    no link of the database covers."""
    ours, theirs = two_companies()
    no_answer_crosses(ours, theirs)
    before = stored(database)

    def ask(account_id):
        url, body = {"give": (f"/systems/{ours['system']}/roles", {"account_id": account_id, "role": "writer"}),
                     "remove": (f"/systems/{ours['system']}/roles/{account_id}/remove", None)}[change]
        response = send("POST", url, ours["admin"], body, **naming(theirs))
        return response.status_code, response.json()

    seen, unknown = ask(theirs["account"]), ask(UNKNOWN)

    assert seen == unknown and seen[0] == 404, (
        f"{change} with the other company's account: {seen}; with an unknown one: {unknown}")
    after = stored(database)
    assert after == before, "a refused request changed something"


def test_a_monitoring_key_reaches_its_own_companys_system_only(database, no_answer_crosses):
    """Red if a send reaches another company's test, or a request can say whose the key is."""
    ours, theirs = two_companies()
    no_answer_crosses(ours, theirs)
    before = stored(database)
    as_ours = naming(theirs)
    as_ours["headers"] = {**as_ours["headers"], **keyed(ours["monitor"])}

    def ask(test):
        response = send("POST", "/monitoring/results", None, result_body(test), **as_ours)
        return response.status_code, response.json()

    seen, unknown = ask(theirs["test"]), ask(UNKNOWN)

    assert seen == unknown and seen[0] == 404, (
        f"a result for the other company's test: {seen}; for an unknown one: {unknown}")
    after = stored(database)
    assert after == before, "a refused send changed something"

    sent = send("POST", "/monitoring/incidents", None,
                {"summary": "canary-a more", "incident_id": "canary-a more"}, **as_ours)
    assert sent.status_code == 201, sent.text
    written = rows(database, "SELECT company_id, version_id FROM incidents WHERE id = %s", sent.json()["id"])
    assert written == [(ours["company"], ours["version"])], "the incident went where the request said"


def test_a_request_cannot_name_the_company_it_writes_to(database, no_answer_crosses):
    """Red if a field or a header of the request decides whose record is made."""
    ours, theirs = two_companies()
    no_answer_crosses(ours, theirs)
    before = stored(database)
    bodies = {"/systems": {"name": "canary-a more", "intended_purpose": "canary-a more"},
              "/accounts": {"email": "canary-a-more@example.com", "name": "canary-a more", "admin": False}}

    for url, body in bodies.items():
        response = send("POST", url, ours["admin"], {**body, "company_id": theirs["company"]}, **naming(theirs))
        assert (response.status_code, response.json()["code"]) == (422, "invalid_input"), response.text
    after = stored(database)
    assert after == before, "a request that named a company changed something"

    for url, body in bodies.items():
        made = send("POST", url, ours["admin"], body, **naming(theirs))
        assert made.status_code == 201, made.text
        table = url.removeprefix("/")
        assert rows(database, f"SELECT company_id FROM {table} WHERE id = %s", made.json()["id"]) == [
            (ours["company"],)], f"{url} wrote to a company the request named"


def test_the_lists_show_only_the_askers_company(database, no_answer_crosses):
    """Red if a list, or a read of one's own records, carries anything of another company."""
    ours, theirs = two_companies()
    no_answer_crosses(ours, theirs)
    with psycopg.connect(database) as owner:  # both approved versions fall due
        owner.execute("UPDATE versions SET next_review_date = (now() AT TIME ZONE 'UTC')::date - 1 "
                      "WHERE state = 'approved'")

    signing_keys = []
    for company in (ours, theirs):
        who, system = company["writer"], company["system"]
        assert [each["id"] for each in call("GET", "/systems", who)] == [system]
        due = [(each["system_id"], each["due"]) for each in call("GET", "/reviews/due", who)]
        assert due == [(system, "monitoring"), (system, "review_date")]
        assert [account["id"] for account in call("GET", "/accounts", who)] == company["accounts"]
        assert call("GET", "/me", who)["company"] == f"{company['marker']} Ltd"
        assert [key["id"] for key in call("GET", f"/systems/{system}/monitoring-keys", who)] == [company["key"]]
        assert [held["account_id"] for held in call("GET", f"/systems/{system}/roles", who)] == company["accounts"][1:]
        for url in (f"/versions/{company['approved']}", f"/versions/{company['version']}",
                    f"/systems/{system}/events", f"/systems/{system}/receipt", f"/systems/{system}/export"):
            call("GET", url, who)  # read only for the scan of what the answer carries
        signing_keys.append(call("GET", "/receipt-keys", who))
    # The service's public signing keys are no company's: each reads the same list.
    assert signing_keys[0] == signing_keys[1] and signing_keys[0][0]["first_signed_at"], signing_keys


def test_an_email_another_company_uses_is_still_reported_as_taken(database):
    """Red if the account that cannot be seen turns the refusal into a different one, or a fault.
    README states this as a limit: an email belongs to one account in the whole service."""
    ours, theirs = two_companies()
    before = stored(database)

    response = send("POST", "/accounts", ours["admin"],
                    {"email": f"{theirs['writer']}@example.com", "name": "someone", "admin": False})

    assert (response.status_code, response.json().get("code")) == (409, "email_taken"), response.text
    after = stored(database)
    assert after == before, "a refused account changed something"


# --- Check 4: the database refuses a link between two companies --------------------------

CROSSING = {
    "a-version-under-their-system":
        "INSERT INTO versions (company_id, system_id, number, state, reason, intended_purpose, opened_by) "
        "VALUES (%(company)s, %(their_system)s, 9, 'superseded', 'incident', 'x', %(account)s)",
    "a-risk-under-their-version":
        "INSERT INTO risks (company_id, version_id, hazard, affects, source, changed_by) "
        "VALUES (%(company)s, %(their_version)s, 'x', 'health', 'intended_use', %(account)s)",
    "their-account-as-approver":
        "UPDATE versions SET approved_by = %(their_account)s WHERE id = %(version)s",
    "a-monitoring-key-for-their-system":
        "INSERT INTO monitoring_keys (company_id, system_id, name, digest, created_by, created_at, expires_at) "
        "VALUES (%(company)s, %(their_system)s, 'x', 'x', %(account)s, now(), now())",
    "their-key-as-a-versions-opener":
        "UPDATE versions SET opened_by_key = %(their_key)s WHERE id = %(version)s",
}


@pytest.mark.parametrize("statement", CROSSING.values(), ids=CROSSING)
def test_the_database_refuses_a_link_across_companies_even_to_a_superuser(database, statement):
    """Red if that link no longer matches the two records' companies."""
    ours, theirs = two_companies()
    wanted = {**{name: ours[name] for name in ("company", "account", "version")},
              **{f"their_{name}": theirs[name] for name in ("system", "version", "account", "key")}}

    with psycopg.connect(database) as owner:
        with pytest.raises(psycopg.errors.ForeignKeyViolation):
            owner.execute(statement, wanted)


# --- Check 5: a history moved to another company -----------------------------------------

OF_VERSIONS = "SELECT id FROM versions WHERE system_id = %(system)s"
OF_RISKS = f"SELECT id FROM risks WHERE version_id IN ({OF_VERSIONS})"
OF_TESTS = f"SELECT id FROM tests WHERE risk_id IN ({OF_RISKS})"
WHOLE_SYSTEM = {
    "systems": "id = %(system)s", "versions": "system_id = %(system)s",
    "risks": f"version_id IN ({OF_VERSIONS})", "measures": f"risk_id IN ({OF_RISKS})",
    "tests": f"risk_id IN ({OF_RISKS})", "runs": f"test_id IN ({OF_TESTS})", "events": "system_id = %(system)s",
    "monitoring_keys": "system_id = %(system)s", "incidents": f"version_id IN ({OF_VERSIONS})",
    "monitoring_sends": "system_id = %(system)s",
}


def test_a_system_moved_to_another_company_does_not_pass_the_history_check(database):
    """Red if the company is left out of the history's hashes."""
    ours, theirs = two_companies()
    (first,), = rows(database, "SELECT min(id) FROM events WHERE system_id = %s", ours["system"])

    with psycopg.connect(database) as superuser:  # past the links and the history's guard
        superuser.execute("SET session_replication_role = replica")
        for table, of_the_system in WHOLE_SYSTEM.items():
            moved = superuser.execute(f"UPDATE {table} SET company_id = %(company)s WHERE {of_the_system}",
                                      {"company": theirs["company"], "system": ours["system"]})
            assert moved.rowcount, f"nothing moved in {table}"

    answer = call("GET", f"/systems/{ours['system']}/history/verify", theirs["writer"])

    assert answer == broken(f"Event {first} does not match its hash.")


# --- Check 6: no company, no rows --------------------------------------------------------

def sees_and_writes_nothing(service, a_row_of, when):
    for table in ("companies", *COMPANY_TABLES):
        seen = service.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
        assert seen == 0, f"{when}, the service sees {seen} rows of {table}"
    for table, row in a_row_of.items():
        columns = ", ".join(row)
        with pytest.raises(psycopg.errors.InsufficientPrivilege, match="row-level security"):
            service.execute(f"INSERT INTO {table} ({columns}) SELECT {columns} "
                            f"FROM jsonb_populate_record(NULL::{table}, %s)", [Jsonb(row)])


def test_with_no_company_named_the_service_sees_and_writes_nothing(database):
    """Red if a setting that was never set, or was set in a transaction now over, shows any row."""
    ours = build("canary-a", 0.3131313131, 0.4141414141)
    a_row_of = {table: veiled(rows(database, f"SELECT to_jsonb(t) - 'id' FROM {table} t LIMIT 1")[0][0])
                for table in COMPANY_TABLES}

    with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as service:
        sees_and_writes_nothing(service, a_row_of, "in a new session")
        with service.transaction():
            service.execute("SELECT set_config('app.company', %s, true)", [str(ours["company"])])
            for table in ("companies", *COMPANY_TABLES):  # the control: named, its rows are there
                assert service.execute(f"SELECT count(*) FROM {table}").fetchone()[0] > 0, table
        sees_and_writes_nothing(service, a_row_of, "after a transaction that named a company")


# --- Check 7: what is looked up before the company is known ------------------------------

def test_each_lookup_before_a_company_reaches_its_own_keys_row_only(database):
    """Red if a lookup returns more than the caller needs, or touches another row."""
    # What these answer and touch holds hashes and digests, so each is compared first and a
    # failure names accounts and counts, never a value.
    _, theirs = two_companies()
    writer, token = theirs["writer"], ACCOUNTS[theirs["writer"]]["token"]
    email, account = f"{writer}@example.com", ACCOUNTS[writer]["id"]
    waiting = call("POST", "/accounts", theirs["admin"],
                   {"email": "waiting@example.com", "name": "canary-b waiting", "admin": False})
    (hashed,), = rows(database, "SELECT password_hash FROM accounts WHERE id = %s", account)
    now, digest = db.now(), accounts.digest(token)
    alive = (now, now - service_sign_in.IDLE, now - service_sign_in.LIFE)

    def others(table, key, value):
        return [veiled(row) for row, in rows(database, f"SELECT to_jsonb(t) - 'last_used_at' FROM {table} t "
                                                       f"WHERE {key} IS DISTINCT FROM %s ORDER BY 1", value)]

    with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as service:
        def ask(query, *params):
            found = service.execute(query, params)
            return [column.name for column in found.description], found.fetchall()

        columns, found = ask("SELECT * FROM token_account(%s, %s, %s, %s)", digest, *alive)
        assert columns == ["id", "name", "email_key", "company_id", "admin", "token"]
        own = found == [(account, writer, email, theirs["company"], False, digest)]
        assert own, f"token_account answers accounts {[row[0] for row in found]}, expected only {account}"
        count = len(ask("SELECT * FROM token_account(%s, %s, %s, %s)", accounts.digest("unknown"), *alive)[1])
        assert count == 0, f"token_account answers an unknown token with {count} rows"

        columns, found = ask("SELECT * FROM sign_in_account(%s)", email)
        assert columns == ["id", "company_id", "password_hash", "disabled_at"]
        own = found == [(account, theirs["company"], hashed, None)]
        assert own, f"sign_in_account answers accounts {[row[0] for row in found]}, expected only {account}"
        count = len(ask("SELECT * FROM sign_in_account(%s)", "nobody@example.com")[1])
        assert count == 0, f"sign_in_account answers an unknown email with {count} rows"

        code = accounts.digest(waiting["setup_code"])
        for why, wrong in (("another account's email", (email, code)),
                           ("a wrong code", ("waiting@example.com", accounts.digest("wrong")))):
            possible = ask("SELECT setup_possible(%s, %s, %s)", *wrong, now)[1]
            assert possible == [(False,)], f"setup_possible with {why}"
            used = ask("SELECT redeem_setup(%s, %s, %s, %s)", *wrong, now, "chosen")[1]
            assert used == [(False,)], f"redeem_setup with {why}"
        possible = ask("SELECT setup_possible(%s, %s, %s)", "waiting@example.com", code, now)[1]
        assert possible == [(True,)], "setup_possible with the account's own email and code"
        before = others("accounts", "id", waiting["id"])
        used = ask("SELECT redeem_setup(%s, %s, %s, %s)", "waiting@example.com", code, now, "chosen")[1]
        assert used == [(True,)], "redeem_setup with the account's own email and code"
        after = others("accounts", "id", waiting["id"])
        assert after == before, "redeem_setup changed another account"
        kept = rows(database, "SELECT password_hash = 'chosen' FROM accounts WHERE id = %s", waiting["id"])
        assert kept == [(True,)], "redeem_setup did not keep the chosen password on its account"

        for address, whose in (("192.0.2.1", "one@example.com"), ("192.0.2.2", "two@example.com")):
            ask("SELECT record_failure(%s, %s, %s)", address, whose, now)
        failures = ask("SELECT * FROM failures_of(%s, %s, %s)", 1, "192.0.2.1", now - timedelta(minutes=1))
        assert failures == (["email", "at"], [("one@example.com", now)]), "failures_of for 192.0.2.1"
        recorded = rows(database, "SELECT address, email FROM sign_in_failures ORDER BY address")
        assert recorded == [("192.0.2.1", "one@example.com"), ("192.0.2.2", "two@example.com")]

        before = others("tokens", "digest", digest)
        ask("SELECT end_token(%s, %s)", digest, now)
        after = others("tokens", "digest", digest)
        assert after == before, "end_token changed another token"
        ended = rows(database, "SELECT ended_at FROM tokens WHERE digest = %s", digest)
        assert ended == [(now,)], "end_token did not end the token it was given"

        monitor = accounts.digest(theirs["monitor"]["key"])
        columns, found = ask("SELECT * FROM monitoring_key(%s, %s)", monitor, now)
        assert columns == ["key_id", "system_id", "name", "company_id"]
        assert found == [(theirs["key"], theirs["system"], "canary-b monitor", theirs["company"])]
        for why, wrong in (("an unknown key", (accounts.digest("unknown"), now)),
                           ("a key past its end", (monitor, now + timedelta(days=31)))):
            count = len(ask("SELECT * FROM monitoring_key(%s, %s)", *wrong)[1])
            assert count == 0, f"monitoring_key answers {why} with {count} rows"
        call("POST", f"/monitoring-keys/{theirs['key']}/revoke", theirs["admin"])
        count = len(ask("SELECT * FROM monitoring_key(%s, %s)", monitor, db.now())[1])
        assert count == 0, f"monitoring_key answers a revoked key with {count} rows"


def test_a_sign_in_sent_with_another_companys_token_ends_it(database):
    """Red if the token sent along survives because it belongs to another company."""
    def me(token):  # the status only: a failure must not show the token
        return client.get("/me", headers=bearer(token)).status_code

    ours, theirs = two_companies()
    sent, other = ACCOUNTS[theirs["writer"]]["token"], ACCOUNTS[theirs["approver"]]["token"]
    status = me(sent)
    assert status == 200, f"/me with the token before the sign-in: {status}"

    response = sign_in(f"{ours['writer']}@example.com", headers=bearer(sent))

    assert response.status_code == 200, response.text
    status = me(sent)
    assert status == 401, "the token sent along still works"
    status = me(other)
    assert status == 200, f"/me with another token of that company after it: {status}"
