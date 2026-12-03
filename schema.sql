-- Article 9 risk management records. Apply once to an empty database:
--     psql "$DATABASE_URL" -f schema.sql
-- Nothing in the service deletes a row.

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
    text_changed_by  jsonb NOT NULL DEFAULT '{}',  -- who last changed the purpose and each note
    opened_by        text NOT NULL,
    overall_residual_judgement  text,
    overall_residual_acceptable boolean,
    next_review_date            date CHECK (isfinite(next_review_date)),
    approved_by                 text,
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
    changed_by           text NOT NULL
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
    changed_by       text NOT NULL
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
    changed_by       text NOT NULL
);

CREATE TABLE runs (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    test_id     bigint NOT NULL REFERENCES tests,
    value       double precision NOT NULL CHECK (value NOT IN ('NaN', 'Infinity', '-Infinity')),
    run_at      timestamptz NOT NULL CHECK (isfinite(run_at)),
    evidence    text NOT NULL CHECK (evidence <> ''),
    recorded_by text NOT NULL,
    recorded_at timestamptz NOT NULL CHECK (isfinite(recorded_at))
);

-- The history: one hash chain per system.
CREATE TABLE events (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    system_id     bigint NOT NULL REFERENCES systems,
    version_id    bigint NOT NULL REFERENCES versions,
    actor         text NOT NULL,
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
