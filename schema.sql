-- Article 9 risk management records. Apply once to an empty database, as a user who may create
-- roles. That user owns the tables:
--     psql "$OWNER_DATABASE_URL" -f schema.sql
-- Nothing in the service deletes a row.
--
-- Every table of a company's data carries its company, and every link between two records matches
-- their companies too, so one company's record cannot point at another's.

CREATE TABLE companies (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name       text NOT NULL CHECK (name <> ''),
    created_at timestamptz NOT NULL DEFAULT now()
);

-- Accounts are disabled, never deleted. Every "by" column below holds an account's id.
CREATE TABLE accounts (
    id                    bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    company_id            bigint NOT NULL REFERENCES companies,
    email                 text NOT NULL CHECK (email <> ''),
    email_key             text NOT NULL UNIQUE,  -- the email trimmed and case-folded
    name                  text NOT NULL CHECK (name <> ''),
    admin                 boolean NOT NULL,
    password_hash         text,  -- Argon2id, carrying its settings; NULL until chosen
    setup_code_hash       text,  -- SHA-256 of the one-time code; NULL once used
    setup_code_expires_at timestamptz,
    created_by            bigint,  -- NULL for the first admin of a company
    created_at            timestamptz NOT NULL,
    disabled_by           bigint,
    disabled_at           timestamptz,
    UNIQUE (id, company_id),
    FOREIGN KEY (created_by, company_id) REFERENCES accounts (id, company_id),
    FOREIGN KEY (disabled_by, company_id) REFERENCES accounts (id, company_id)
);

CREATE TABLE tokens (
    digest       text PRIMARY KEY,  -- SHA-256 of the token, which is not stored
    company_id   bigint NOT NULL,
    account_id   bigint NOT NULL,
    created_at   timestamptz NOT NULL,
    last_used_at timestamptz NOT NULL,
    ended_at     timestamptz,
    FOREIGN KEY (account_id, company_id) REFERENCES accounts (id, company_id)
);

CREATE TABLE sign_in_failures (
    id      bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    address text NOT NULL,  -- the connection's peer
    email   text NOT NULL,  -- trimmed and case-folded
    at      timestamptz NOT NULL
);
CREATE INDEX sign_in_failures_by_address ON sign_in_failures (address, at);

CREATE TABLE systems (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    company_id bigint NOT NULL REFERENCES companies,
    name       text NOT NULL CHECK (name <> ''),
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (id, company_id)
);

CREATE TABLE versions (
    id               bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    company_id       bigint NOT NULL,
    system_id        bigint NOT NULL,
    number           integer NOT NULL,
    state            text NOT NULL DEFAULT 'draft'
                     CHECK (state IN ('draft', 'in_review', 'approved', 'superseded')),
    reason           text NOT NULL
                     CHECK (reason IN ('initial', 'scheduled_review', 'substantial_modification',
                                       'post_market_data', 'incident')),
    intended_purpose text NOT NULL CHECK (intended_purpose <> ''),
    misuse_note      text NOT NULL DEFAULT '',  -- 9(2)(b)
    interaction_note text NOT NULL DEFAULT '',  -- 9(4)
    deployer_note    text NOT NULL DEFAULT '',  -- 9(5), last subparagraph
    vulnerable_note  text NOT NULL DEFAULT '',  -- 9(9)
    post_market_note text NOT NULL DEFAULT '',  -- 9(2)(c)
    text_changed_by  jsonb NOT NULL DEFAULT '{}',  -- account that last changed the purpose and each note
    opened_by        bigint NOT NULL,
    overall_residual_judgement  text,
    overall_residual_acceptable boolean,
    next_review_date            date CHECK (isfinite(next_review_date)),
    approved_by                 bigint,
    approved_at                 timestamptz CHECK (isfinite(approved_at)),
    approved_fingerprint        text,
    accepted_set_aside          jsonb,  -- what the approver accepted: kind, id, reason
    UNIQUE (system_id, number),
    UNIQUE (id, company_id),
    FOREIGN KEY (system_id, company_id) REFERENCES systems (id, company_id),
    FOREIGN KEY (opened_by, company_id) REFERENCES accounts (id, company_id),
    FOREIGN KEY (approved_by, company_id) REFERENCES accounts (id, company_id)
);

-- At most one version of a system is being worked on, and at most one is approved.
CREATE UNIQUE INDEX one_open_version ON versions (system_id) WHERE state IN ('draft', 'in_review');
CREATE UNIQUE INDEX one_approved_version ON versions (system_id) WHERE state = 'approved';

CREATE TABLE risks (
    id                   bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    company_id           bigint NOT NULL,
    version_id           bigint NOT NULL,
    hazard               text NOT NULL CHECK (hazard <> ''),
    affects              text NOT NULL CHECK (affects IN ('health', 'safety', 'fundamental_rights')),
    source               text NOT NULL
                         CHECK (source IN ('intended_use', 'foreseeable_misuse', 'post_market')),
    severity             integer CHECK (severity BETWEEN 1 AND 5),
    likelihood           integer CHECK (likelihood BETWEEN 1 AND 5),
    residual_severity    integer CHECK (residual_severity BETWEEN 1 AND 5),
    residual_likelihood  integer CHECK (residual_likelihood BETWEEN 1 AND 5),
    residual_acceptable  boolean,
    rationale            text NOT NULL DEFAULT '',
    outside_scope_reason text,  -- 9(3); NULL means in scope
    withdrawn_reason     text,  -- NULL means live
    changed_by           bigint NOT NULL,
    UNIQUE (id, company_id),
    FOREIGN KEY (version_id, company_id) REFERENCES versions (id, company_id),
    FOREIGN KEY (changed_by, company_id) REFERENCES accounts (id, company_id)
);

CREATE TABLE measures (
    id               bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    company_id       bigint NOT NULL,
    risk_id          bigint NOT NULL,
    kind             text NOT NULL CHECK (kind IN ('design', 'control', 'information')),
    description      text NOT NULL CHECK (description <> ''),
    status           text NOT NULL CHECK (status IN ('planned', 'implemented')),
    requirements     integer[] NOT NULL DEFAULT '{}'
                     CHECK (requirements <@ ARRAY[10, 11, 12, 13, 14, 15]),  -- Articles affected
    withdrawn_reason text,
    changed_by       bigint NOT NULL,
    FOREIGN KEY (risk_id, company_id) REFERENCES risks (id, company_id),
    FOREIGN KEY (changed_by, company_id) REFERENCES accounts (id, company_id)
);

CREATE TABLE tests (
    id               bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    company_id       bigint NOT NULL,
    risk_id          bigint NOT NULL,
    metric           text NOT NULL CHECK (metric <> ''),
    comparator       text NOT NULL CHECK (comparator IN ('>=', '<=')),
    threshold        double precision NOT NULL CHECK (threshold NOT IN ('NaN', 'Infinity', '-Infinity')),
    pass_mark_set_at timestamptz NOT NULL CHECK (isfinite(pass_mark_set_at)),
    copied_from_id   bigint,  -- the same test in the version it was copied from
    withdrawn_reason text,
    changed_by       bigint NOT NULL,
    UNIQUE (id, company_id),
    FOREIGN KEY (risk_id, company_id) REFERENCES risks (id, company_id),
    FOREIGN KEY (copied_from_id, company_id) REFERENCES tests (id, company_id),
    FOREIGN KEY (changed_by, company_id) REFERENCES accounts (id, company_id)
);

CREATE TABLE runs (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    company_id  bigint NOT NULL,
    test_id     bigint NOT NULL,
    value       double precision NOT NULL CHECK (value NOT IN ('NaN', 'Infinity', '-Infinity')),
    run_at      timestamptz NOT NULL CHECK (isfinite(run_at)),
    evidence    text NOT NULL CHECK (evidence <> ''),
    recorded_by bigint NOT NULL,
    recorded_at timestamptz NOT NULL CHECK (isfinite(recorded_at)),
    FOREIGN KEY (test_id, company_id) REFERENCES tests (id, company_id),
    FOREIGN KEY (recorded_by, company_id) REFERENCES accounts (id, company_id)
);

-- The history: one hash chain per system.
CREATE TABLE events (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    company_id    bigint NOT NULL,
    system_id     bigint NOT NULL,
    version_id    bigint NOT NULL,
    actor         bigint NOT NULL,
    actor_name    text NOT NULL,  -- the account's name at that moment
    action        text NOT NULL,
    data          json NOT NULL,  -- json, not jsonb: numbers are kept exactly as written
    at            timestamptz NOT NULL CHECK (isfinite(at)),
    previous_hash text NOT NULL,
    hash          text NOT NULL,
    FOREIGN KEY (system_id, company_id) REFERENCES systems (id, company_id),
    FOREIGN KEY (version_id, company_id) REFERENCES versions (id, company_id),
    FOREIGN KEY (actor, company_id) REFERENCES accounts (id, company_id)
);
CREATE INDEX events_by_system ON events (system_id, id);

CREATE FUNCTION refuse_history_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'history events cannot be changed or removed';
END $$;

CREATE TRIGGER events_keep_rows BEFORE UPDATE OR DELETE ON events
    FOR EACH ROW EXECUTE FUNCTION refuse_history_change();
CREATE TRIGGER events_keep_table BEFORE TRUNCATE ON events
    FOR EACH STATEMENT EXECUTE FUNCTION refuse_history_change();

-- Piece 1b: roles per AI system
-- A role event belongs to the system, not to a version.
ALTER TABLE events ALTER COLUMN version_id DROP NOT NULL;

-- Piece 3: the monitoring address

-- A key a monitoring tool sends results and incidents with, for one system. Never deleted.
CREATE TABLE monitoring_keys (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    company_id bigint NOT NULL,
    system_id  bigint NOT NULL,
    name       text NOT NULL CHECK (name <> ''),
    digest     text NOT NULL UNIQUE,  -- SHA-256 of the key, which is not stored
    created_by bigint NOT NULL,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    revoked_by bigint,
    revoked_at timestamptz,
    UNIQUE (id, company_id),
    FOREIGN KEY (system_id, company_id) REFERENCES systems (id, company_id),
    FOREIGN KEY (created_by, company_id) REFERENCES accounts (id, company_id),
    FOREIGN KEY (revoked_by, company_id) REFERENCES accounts (id, company_id)
);

-- Who acted is an account or a monitoring key: exactly one. A key's name at that moment is kept
-- on the row (for an event, in actor_name), so nothing that reads the history reads the keys.
ALTER TABLE events ALTER COLUMN actor DROP NOT NULL,
    ADD COLUMN actor_key bigint,
    ADD FOREIGN KEY (actor_key, company_id) REFERENCES monitoring_keys (id, company_id),
    ADD CONSTRAINT events_one_actor CHECK ((actor IS NULL) <> (actor_key IS NULL));
ALTER TABLE runs ALTER COLUMN recorded_by DROP NOT NULL,
    ADD COLUMN sent_by bigint,
    ADD FOREIGN KEY (sent_by, company_id) REFERENCES monitoring_keys (id, company_id),
    ADD COLUMN sent_by_name text,
    ADD CONSTRAINT runs_one_recorder CHECK ((recorded_by IS NULL) <> (sent_by IS NULL)),
    ADD CONSTRAINT runs_sender_named CHECK ((sent_by IS NULL) = (sent_by_name IS NULL));
ALTER TABLE versions ALTER COLUMN opened_by DROP NOT NULL,
    ADD COLUMN opened_by_key bigint,
    ADD FOREIGN KEY (opened_by_key, company_id) REFERENCES monitoring_keys (id, company_id),
    ADD CONSTRAINT versions_one_opener CHECK ((opened_by IS NULL) <> (opened_by_key IS NULL));

-- Part of its version's content; not copied to later versions.
CREATE TABLE incidents (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    company_id   bigint NOT NULL,
    version_id   bigint NOT NULL,
    incident_id  text NOT NULL CHECK (incident_id <> ''),  -- the tool's own id
    summary      text NOT NULL CHECK (summary <> ''),
    sent_by      bigint NOT NULL,
    sent_by_name text NOT NULL,
    received_at  timestamptz NOT NULL CHECK (isfinite(received_at)),
    FOREIGN KEY (version_id, company_id) REFERENCES versions (id, company_id),
    FOREIGN KEY (sent_by, company_id) REFERENCES monitoring_keys (id, company_id)
);

-- Every result and incident a system took, by the tool's own id: what decides "the same
-- contents", the version it went to, and the first answer, given again to the same contents.
CREATE TABLE monitoring_sends (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    company_id bigint NOT NULL,
    system_id  bigint NOT NULL,
    kind       text NOT NULL CHECK (kind IN ('result', 'incident')),
    sent_id    text NOT NULL CHECK (sent_id <> ''),  -- result_id or incident_id, at most 200 characters
    contents   json NOT NULL,
    version_id bigint NOT NULL,
    status     integer NOT NULL,
    answer     json NOT NULL,
    UNIQUE (system_id, kind, sent_id),
    FOREIGN KEY (system_id, company_id) REFERENCES systems (id, company_id),
    FOREIGN KEY (version_id, company_id) REFERENCES versions (id, company_id)
);

-- Piece 4, the signed receipt: every key that has signed a receipt the service gave out.
-- Service-wide, like the key it lists. The service only ever adds a key.
CREATE TABLE receipt_keys (
    id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    key             text NOT NULL UNIQUE,  -- the verifier key: name+key ID+public key
    first_signed_at timestamptz NOT NULL
);

CREATE FUNCTION refuse_receipt_key_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'receipt keys cannot be changed or removed';
END $$;

CREATE TRIGGER receipt_keys_keep_rows BEFORE UPDATE OR DELETE ON receipt_keys
    FOR EACH ROW EXECUTE FUNCTION refuse_receipt_key_change();
CREATE TRIGGER receipt_keys_keep_table BEFORE TRUNCATE ON receipt_keys
    FOR EACH STATEMENT EXECUTE FUNCTION refuse_receipt_key_change();

-- Customers kept apart -----------------------------------------------------------------------

-- The service logs in as a login of its own: a member of this role and of nothing else, owning
-- nothing. The role cannot log in, and there is one per database server.
DO $$ BEGIN
    CREATE ROLE art9_service NOLOGIN;
EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL;
END $$;

-- Row rules. The service names a company for each transaction, and a statement then sees and
-- writes that company's rows only. With none named, or one named in a transaction that has ended,
-- it sees and writes no row. The rules bind neither the tables' owner nor a superuser.
ALTER TABLE companies ENABLE ROW LEVEL SECURITY;
CREATE POLICY one_company ON companies USING (id = nullif(current_setting('app.company', true), '')::bigint);
ALTER TABLE accounts ENABLE ROW LEVEL SECURITY;
CREATE POLICY one_company ON accounts USING (company_id = nullif(current_setting('app.company', true), '')::bigint);
ALTER TABLE tokens ENABLE ROW LEVEL SECURITY;
CREATE POLICY one_company ON tokens USING (company_id = nullif(current_setting('app.company', true), '')::bigint);
ALTER TABLE systems ENABLE ROW LEVEL SECURITY;
CREATE POLICY one_company ON systems USING (company_id = nullif(current_setting('app.company', true), '')::bigint);
ALTER TABLE versions ENABLE ROW LEVEL SECURITY;
CREATE POLICY one_company ON versions USING (company_id = nullif(current_setting('app.company', true), '')::bigint);
ALTER TABLE risks ENABLE ROW LEVEL SECURITY;
CREATE POLICY one_company ON risks USING (company_id = nullif(current_setting('app.company', true), '')::bigint);
ALTER TABLE measures ENABLE ROW LEVEL SECURITY;
CREATE POLICY one_company ON measures USING (company_id = nullif(current_setting('app.company', true), '')::bigint);
ALTER TABLE tests ENABLE ROW LEVEL SECURITY;
CREATE POLICY one_company ON tests USING (company_id = nullif(current_setting('app.company', true), '')::bigint);
ALTER TABLE runs ENABLE ROW LEVEL SECURITY;
CREATE POLICY one_company ON runs USING (company_id = nullif(current_setting('app.company', true), '')::bigint);
ALTER TABLE events ENABLE ROW LEVEL SECURITY;
CREATE POLICY one_company ON events USING (company_id = nullif(current_setting('app.company', true), '')::bigint);
ALTER TABLE monitoring_keys ENABLE ROW LEVEL SECURITY;
CREATE POLICY one_company ON monitoring_keys USING (company_id = nullif(current_setting('app.company', true), '')::bigint);
ALTER TABLE incidents ENABLE ROW LEVEL SECURITY;
CREATE POLICY one_company ON incidents USING (company_id = nullif(current_setting('app.company', true), '')::bigint);
ALTER TABLE monitoring_sends ENABLE ROW LEVEL SECURITY;
CREATE POLICY one_company ON monitoring_sends USING (company_id = nullif(current_setting('app.company', true), '')::bigint);

-- What the service may do: never delete or truncate, and only add to the history and to the list
-- of keys that signed receipts. That list holds no company's data, so it has no rule: every
-- company reads it whole. It reaches the failed sign-ins through the functions below alone.
GRANT SELECT, INSERT, UPDATE ON accounts, tokens, systems, versions, risks, measures, tests, runs,
    monitoring_keys, incidents, monitoring_sends TO art9_service;
GRANT SELECT, INSERT ON events, receipt_keys TO art9_service;
GRANT SELECT, UPDATE ON companies TO art9_service;

-- Before a request has a company, these functions are the only way in. Each does one lookup or
-- write by an exact key, as the tables' owner, and returns only what the caller then needs.

-- The account behind a live token, noting the token's use.
CREATE FUNCTION token_account(sent text, moment timestamptz, used_since timestamptz, made_since timestamptz)
RETURNS TABLE (id bigint, name text, email_key text, company_id bigint, admin boolean, token text)
LANGUAGE sql SECURITY DEFINER AS $$
    UPDATE tokens t SET last_used_at = moment FROM accounts a
    WHERE t.digest = sent AND t.ended_at IS NULL AND t.last_used_at > used_since AND t.created_at > made_since
      AND a.id = t.account_id AND a.disabled_at IS NULL
    RETURNING a.id, a.name, a.email_key, a.company_id, a.admin, t.digest
$$;

-- A sign-in sent with a token ends it, whichever company it belongs to.
CREATE FUNCTION end_token(sent text, moment timestamptz) RETURNS void
LANGUAGE sql SECURITY DEFINER AS $$
    UPDATE tokens SET ended_at = moment WHERE digest = sent AND ended_at IS NULL
$$;

CREATE FUNCTION sign_in_account(wanted_email text)
RETURNS TABLE (id bigint, company_id bigint, password_hash text, disabled_at timestamptz)
LANGUAGE sql SECURITY DEFINER AS $$
    -- FOR SHARE waits for a change of this password, so the old one cannot slip past it.
    SELECT id, company_id, password_hash, disabled_at FROM accounts WHERE email_key = wanted_email FOR SHARE
$$;

-- What a setup code can still be used for: one definition, asked before the password is hashed
-- and again while the code is used.
CREATE FUNCTION redeemable(account accounts, wanted_email text, wanted_code text, moment timestamptz)
RETURNS boolean LANGUAGE sql AS $$
    SELECT account.email_key = wanted_email AND account.setup_code_hash = wanted_code
       AND account.setup_code_expires_at > moment AND account.password_hash IS NULL
       AND account.disabled_at IS NULL
$$;

CREATE FUNCTION setup_possible(wanted_email text, wanted_code text, moment timestamptz) RETURNS boolean
LANGUAGE sql SECURITY DEFINER AS $$
    SELECT EXISTS (SELECT 1 FROM accounts a WHERE redeemable(a, wanted_email, wanted_code, moment))
$$;

-- Whether the code was used: not when it was used or replaced since it was looked at.
CREATE FUNCTION redeem_setup(wanted_email text, wanted_code text, moment timestamptz, chosen text)
RETURNS boolean LANGUAGE sql SECURITY DEFINER AS $$
    WITH used AS (
        UPDATE accounts a SET password_hash = chosen, setup_code_hash = NULL, setup_code_expires_at = NULL
        WHERE redeemable(a, wanted_email, wanted_code, moment)
        RETURNING 1)
    SELECT count(*) > 0 FROM used
$$;

-- The monitoring key behind a live key sent, and the company it sends for.
CREATE FUNCTION monitoring_key(sent text, moment timestamptz)
RETURNS TABLE (key_id bigint, system_id bigint, name text, company_id bigint)
LANGUAGE sql SECURITY DEFINER AS $$
    SELECT k.id, k.system_id, k.name, k.company_id FROM monitoring_keys k
    WHERE k.digest = sent AND k.revoked_at IS NULL AND k.expires_at > moment
$$;

-- Takes the address's turn, held until the transaction ends, so that tries made at the same
-- moment are checked and counted one at a time. Then reads the address's failures.
CREATE FUNCTION failures_of(turn bigint, wanted_address text, since timestamptz)
RETURNS TABLE (email text, at timestamptz) LANGUAGE sql SECURITY DEFINER AS $$
    SELECT pg_advisory_xact_lock(turn);
    SELECT email, at FROM sign_in_failures WHERE address = wanted_address AND at > since ORDER BY at
$$;

CREATE FUNCTION record_failure(wanted_address text, wanted_email text, moment timestamptz) RETURNS void
LANGUAGE sql SECURITY DEFINER AS $$
    INSERT INTO sign_in_failures (address, email, at) VALUES (wanted_address, wanted_email, moment)
$$;

-- Nobody may run a function of this file but the lookups, and only the service those. Each lookup
-- reads names in this schema first and temporary objects last, so nothing a session makes can
-- stand in for a table.
DO $$
DECLARE
    lookups regprocedure[] := ARRAY[
        'token_account(text, timestamptz, timestamptz, timestamptz)', 'end_token(text, timestamptz)',
        'sign_in_account(text)', 'setup_possible(text, text, timestamptz)',
        'redeem_setup(text, text, timestamptz, text)', 'failures_of(bigint, text, timestamptz)',
        'record_failure(text, text, timestamptz)', 'monitoring_key(text, timestamptz)'];
    routine regprocedure;
BEGIN
    FOREACH routine IN ARRAY lookups
        || ARRAY['refuse_history_change()', 'refuse_receipt_key_change()',
                 'redeemable(accounts, text, text, timestamptz)']::regprocedure[]
    LOOP
        EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM PUBLIC', routine);
    END LOOP;
    FOREACH routine IN ARRAY lookups LOOP
        EXECUTE format('ALTER FUNCTION %s SET search_path = %I, pg_temp', routine, current_schema());
        EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO art9_service', routine);
    END LOOP;
    EXECUTE format('GRANT USAGE ON SCHEMA %I TO art9_service', current_schema());
END $$;
