-- Refresh sessions: our own 30-day refresh tokens (opaque, hashed at rest),
-- used to mint fresh hourly access tokens without re-running OAuth.
-- Access tokens are short-lived JWTs (1h) and are NOT stored here.
CREATE TABLE IF NOT EXISTS refresh_sessions (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash  TEXT NOT NULL UNIQUE,      -- SHA-256 of the opaque token
    family_id   UUID NOT NULL,             -- groups rotated tokens for anti-replay revocation
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ NOT NULL,
    rotated_at  TIMESTAMPTZ,               -- set when replaced; a rotated token must not be reused
    revoked_at  TIMESTAMPTZ                -- set on reuse-of-rotated / explicit revoke
);

CREATE INDEX IF NOT EXISTS idx_refresh_sessions_user ON refresh_sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_refresh_sessions_family ON refresh_sessions(family_id);