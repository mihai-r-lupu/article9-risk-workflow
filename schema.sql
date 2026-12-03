-- Article 9 risk management records. Apply once to an empty database:
--     psql "$DATABASE_URL" -f schema.sql
-- Nothing in the service deletes a row.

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
    created_by            bigint REFERENCES accounts,  -- NULL for the first admin
    created_at            timestamptz NOT NULL,
    disabled_by           bigint REFERENCES accounts,
    disabled_at           timestamptz
);

CREATE TABLE tokens (
    digest       text PRIMARY KEY,  -- SHA-256 of the token, which is not stored
    account_id   bigint NOT NULL REFERENCES accounts,
    created_at   timestamptz NOT NULL,
    last_used_at timestamptz NOT NULL,
    ended_at     timestamptz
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
    name       text NOT NULL CHECK (name <> ''),
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE versions (
    id               bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    system_id        bigint NOT NULL REFERENCES systems,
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
    opened_by        bigint NOT NULL REFERENCES accounts,
    overall_residual_judgement  text,
    overall_residual_acceptable boolean,
    next_review_date            date CHECK (isfinite(next_review_date)),
    approved_by                 bigint REFERENCES accounts,
    approved_at                 timestamptz CHECK (isfinite(approved_at)),
    approved_fingerprint        text,
    accepted_set_aside          jsonb,  -- what the approver accepted: kind, id, reason
    UNIQUE (system_id, number)
);

-- At most one version of a system is being worked on, and at most one is approved.
CREATE UNIQUE INDEX one_open_version ON versions (system_id) WHERE state IN ('draft', 'in_review');
CREATE UNIQUE INDEX one_approved_version ON versions (system_id) WHERE state = 'approved';

CREATE TABLE risks (
    id                   bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    version_id           bigint NOT NULL REFERENCES versions,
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
    changed_by           bigint NOT NULL REFERENCES accounts
);

CREATE TABLE measures (
    id               bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    risk_id          bigint NOT NULL REFERENCES risks,
    kind             text NOT NULL CHECK (kind IN ('design', 'control', 'information')),
    description      text NOT NULL CHECK (description <> ''),
    status           text NOT NULL CHECK (status IN ('planned', 'implemented')),
    requirements     integer[] NOT NULL DEFAULT '{}'
                     CHECK (requirements <@ ARRAY[10, 11, 12, 13, 14, 15]),  -- Articles affected
    withdrawn_reason text,
    changed_by       bigint NOT NULL REFERENCES accounts
);

CREATE TABLE tests (
    id               bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    risk_id          bigint NOT NULL REFERENCES risks,
    metric           text NOT NULL CHECK (metric <> ''),
    comparator       text NOT NULL CHECK (comparator IN ('>=', '<=')),
    threshold        double precision NOT NULL CHECK (threshold NOT IN ('NaN', 'Infinity', '-Infinity')),
    pass_mark_set_at timestamptz NOT NULL CHECK (isfinite(pass_mark_set_at)),
    copied_from_id   bigint REFERENCES tests,  -- the same test in the version it was copied from
    withdrawn_reason text,
    changed_by       bigint NOT NULL REFERENCES accounts
);

CREATE TABLE runs (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    test_id     bigint NOT NULL REFERENCES tests,
    value       double precision NOT NULL CHECK (value NOT IN ('NaN', 'Infinity', '-Infinity')),
    run_at      timestamptz NOT NULL CHECK (isfinite(run_at)),
    evidence    text NOT NULL CHECK (evidence <> ''),
    recorded_by bigint NOT NULL REFERENCES accounts,
    recorded_at timestamptz NOT NULL CHECK (isfinite(recorded_at))
);

-- The history: one hash chain per system.
CREATE TABLE events (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    system_id     bigint NOT NULL REFERENCES systems,
    version_id    bigint NOT NULL REFERENCES versions,
    actor         bigint NOT NULL REFERENCES accounts,
    actor_name    text NOT NULL,  -- the account's name at that moment
    action        text NOT NULL,
    data          json NOT NULL,  -- json, not jsonb: numbers are kept exactly as written
    at            timestamptz NOT NULL CHECK (isfinite(at)),
    previous_hash text NOT NULL,
    hash          text NOT NULL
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
    system_id  bigint NOT NULL REFERENCES systems,
    name       text NOT NULL CHECK (name <> ''),
    digest     text NOT NULL UNIQUE,  -- SHA-256 of the key, which is not stored
    created_by bigint NOT NULL REFERENCES accounts,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    revoked_by bigint REFERENCES accounts,
    revoked_at timestamptz
);

-- Who acted is an account or a monitoring key: exactly one. A key's name at that moment is kept
-- on the row (for an event, in actor_name), so nothing that reads the history reads the keys.
ALTER TABLE events ALTER COLUMN actor DROP NOT NULL,
    ADD COLUMN actor_key bigint REFERENCES monitoring_keys,
    ADD CONSTRAINT events_one_actor CHECK ((actor IS NULL) <> (actor_key IS NULL));
ALTER TABLE runs ALTER COLUMN recorded_by DROP NOT NULL,
    ADD COLUMN sent_by bigint REFERENCES monitoring_keys,
    ADD COLUMN sent_by_name text,
    ADD CONSTRAINT runs_one_recorder CHECK ((recorded_by IS NULL) <> (sent_by IS NULL)),
    ADD CONSTRAINT runs_sender_named CHECK ((sent_by IS NULL) = (sent_by_name IS NULL));
ALTER TABLE versions ALTER COLUMN opened_by DROP NOT NULL,
    ADD COLUMN opened_by_key bigint REFERENCES monitoring_keys,
    ADD CONSTRAINT versions_one_opener CHECK ((opened_by IS NULL) <> (opened_by_key IS NULL));

-- Part of its version's content; not copied to later versions.
CREATE TABLE incidents (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    version_id   bigint NOT NULL REFERENCES versions,
    incident_id  text NOT NULL CHECK (incident_id <> ''),  -- the tool's own id
    summary      text NOT NULL CHECK (summary <> ''),
    sent_by      bigint NOT NULL REFERENCES monitoring_keys,
    sent_by_name text NOT NULL,
    received_at  timestamptz NOT NULL CHECK (isfinite(received_at))
);

-- Every result and incident a system took, by the tool's own id: what decides "the same
-- contents", the version it went to, and the first answer, given again to the same contents.
CREATE TABLE monitoring_sends (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    system_id  bigint NOT NULL REFERENCES systems,
    kind       text NOT NULL CHECK (kind IN ('result', 'incident')),
    sent_id    text NOT NULL CHECK (sent_id <> ''),  -- result_id or incident_id, at most 200 characters
    contents   json NOT NULL,
    version_id bigint NOT NULL REFERENCES versions,
    status     integer NOT NULL,
    answer     json NOT NULL,
    UNIQUE (system_id, kind, sent_id)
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
