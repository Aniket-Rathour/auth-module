-- Accounts, sessions, tokens and the audit trail.
-- Ids are random hex strings made by the core. Every time is timestamptz (UTC).
-- Constraints do real work here: they are the last line of defence if the application has a bug.

CREATE TABLE users (
    id            text        PRIMARY KEY,
    email         text        NOT NULL,
    password_hash text        NOT NULL,
    status        text        NOT NULL CHECK (status IN ('unverified', 'active', 'locked', 'deleted')),
    mfa_enabled   boolean     NOT NULL DEFAULT false,
    created_at    timestamptz NOT NULL,
    deleted_at    timestamptz,
    -- Two requests registering one address at once cannot both win: the database decides.
    CONSTRAINT users_email_key UNIQUE (email),
    -- The core always normalizes; this refuses a row that was not (so "Alice@x.com" and "alice@x.com" cannot be two accounts).
    CONSTRAINT users_email_normalized CHECK (email = lower(email) AND email = btrim(email) AND length(email) BETWEEN 3 AND 254),
    CONSTRAINT users_deleted_has_time CHECK ((status = 'deleted') = (deleted_at IS NOT NULL))
);
CREATE INDEX users_deleted_idx ON users (deleted_at) WHERE status = 'deleted';

-- Role names the system knows. Permissions are decided in code (httpauth.RBAC), not here.
CREATE TABLE roles (
    name text PRIMARY KEY CHECK (name ~ '^[a-z][a-z0-9_:.-]{0,63}$')
);

CREATE TABLE user_roles (
    user_id    text        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    role       text        NOT NULL REFERENCES roles (name) ON UPDATE CASCADE ON DELETE RESTRICT,
    granted_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, role)
);
CREATE INDEX user_roles_role_idx ON user_roles (role);

CREATE TABLE sessions (
    id         text        PRIMARY KEY,
    user_id    text        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    family_id  text        NOT NULL,
    device     text        NOT NULL DEFAULT '',
    ip         text        NOT NULL DEFAULT '',
    user_agent text        NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    CONSTRAINT sessions_expires_after_created CHECK (expires_at > created_at)
);
CREATE INDEX sessions_user_live_idx ON sessions (user_id) WHERE revoked_at IS NULL;
CREATE INDEX sessions_family_idx ON sessions (family_id);
CREATE INDEX sessions_expires_idx ON sessions (expires_at);

-- Only the SHA-256 of a refresh token is stored: a copy of this table is not a set of working tokens.
CREATE TABLE refresh_tokens (
    hash       text        PRIMARY KEY,
    session_id text        NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    family_id  text        NOT NULL,
    user_id    text        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    used_at    timestamptz
);
CREATE INDEX refresh_tokens_session_idx ON refresh_tokens (session_id);
CREATE INDEX refresh_tokens_expires_idx ON refresh_tokens (expires_at);

-- Email verification, password reset and email change links. Hashed, single use.
CREATE TABLE one_time_tokens (
    hash       text        PRIMARY KEY,
    purpose    text        NOT NULL CHECK (purpose IN ('verify_email', 'reset_password', 'change_email')),
    user_id    text        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    data       text        NOT NULL DEFAULT '',
    expires_at timestamptz NOT NULL,
    used_at    timestamptz
);
CREATE INDEX one_time_tokens_user_idx ON one_time_tokens (user_id);
CREATE INDEX one_time_tokens_expires_idx ON one_time_tokens (expires_at);

-- The audit trail. No foreign key to users: it must outlive a purged account.
-- It holds no secrets and no email addresses. Rows can be added and deleted by retention jobs, never edited.
CREATE TABLE audit_events (
    id         bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    time       timestamptz NOT NULL,
    type       text        NOT NULL,
    user_id    text        NOT NULL DEFAULT '',
    session_id text        NOT NULL DEFAULT '',
    ip         text        NOT NULL DEFAULT '',
    user_agent text        NOT NULL DEFAULT '',
    reason     text        NOT NULL DEFAULT ''
);
CREATE INDEX audit_events_time_idx ON audit_events (time);
CREATE INDEX audit_events_user_idx ON audit_events (user_id, time) WHERE user_id <> '';
CREATE INDEX audit_events_type_idx ON audit_events (type, time);

CREATE FUNCTION audit_events_no_update() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_events rows cannot be changed';
END
$$;
CREATE TRIGGER audit_events_immutable BEFORE UPDATE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION audit_events_no_update();
