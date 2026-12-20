-- Supabase / PostgreSQL Row-Level Security for Secure Login Testing.
-- Safe to run more than once. The tables themselves are created by the Alembic migrations
-- (see migrations/); this file enables and (re)applies the row-level-security policies.

-- 1) Tables (same shape the app creates)
CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    username VARCHAR(100) UNIQUE NOT NULL,
    password TEXT,                              -- NULL for Google accounts
    secret TEXT,                                -- TOTP secret
    passkey_enabled BOOLEAN DEFAULT FALSE,
    email TEXT,
    email_verified BOOLEAN DEFAULT FALSE,
    google_sub TEXT,
    auth_provider VARCHAR(10) DEFAULT 'password',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_login TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    failed_login_attempts INTEGER DEFAULT 0,
    account_locked_until TIMESTAMP,
    disabled BOOLEAN DEFAULT FALSE
);

CREATE TABLE IF NOT EXISTS passkeys (
    id SERIAL PRIMARY KEY,
    user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
    credential_id TEXT NOT NULL UNIQUE,
    public_key TEXT NOT NULL,
    sign_count INTEGER DEFAULT 0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    name TEXT,
    last_used_at TIMESTAMP
);

CREATE TABLE IF NOT EXISTS email_codes (
    id SERIAL PRIMARY KEY,
    user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
    purpose VARCHAR(20) NOT NULL,
    email TEXT NOT NULL,
    code_hash TEXT NOT NULL,
    expires_at TIMESTAMP NOT NULL,
    attempts INTEGER DEFAULT 0,
    used BOOLEAN DEFAULT FALSE,
    created_at TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS recovery_codes (
    id SERIAL PRIMARY KEY,
    user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
    code_hash TEXT NOT NULL,
    used BOOLEAN DEFAULT FALSE,
    used_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS user_sessions (
    id TEXT PRIMARY KEY,
    user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
    created_at TIMESTAMP NOT NULL,
    last_seen TIMESTAMP NOT NULL,
    ip TEXT,
    user_agent TEXT,
    device TEXT,
    location TEXT,
    method VARCHAR(12),
    completed BOOLEAN DEFAULT FALSE,
    revoked BOOLEAN DEFAULT FALSE,
    ended_at TIMESTAMP
);

-- Columns added later (safe if the tables already exist from an older version)
ALTER TABLE passkeys ADD COLUMN IF NOT EXISTS name TEXT;
ALTER TABLE passkeys ADD COLUMN IF NOT EXISTS last_used_at TIMESTAMP;

CREATE TABLE IF NOT EXISTS trusted_devices (
    id SERIAL PRIMARY KEY,
    user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    device TEXT,
    ip TEXT,
    created_at TIMESTAMP NOT NULL,
    last_used TIMESTAMP,
    expires_at TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS security_events (
    id SERIAL PRIMARY KEY,
    at TIMESTAMP NOT NULL,
    event TEXT NOT NULL,
    level VARCHAR(10),
    user_id INTEGER,
    ip TEXT,
    details TEXT
);

ALTER TABLE users ADD COLUMN IF NOT EXISTS disabled BOOLEAN DEFAULT FALSE;

CREATE TABLE IF NOT EXISTS oauth_identities (
    id SERIAL PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    provider VARCHAR(20) NOT NULL,
    subject TEXT NOT NULL,
    email TEXT,
    created_at TIMESTAMP NOT NULL,
    UNIQUE (provider, subject)
);

-- 2) Helper functions (the app sets app.current_user_id / app.is_admin per connection)
CREATE OR REPLACE FUNCTION get_session_user_id()
RETURNS INTEGER AS $$
BEGIN
    RETURN current_setting('app.current_user_id', TRUE)::INTEGER;
EXCEPTION
    WHEN OTHERS THEN
        RETURN NULL;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

CREATE OR REPLACE FUNCTION is_admin()
RETURNS BOOLEAN AS $$
BEGIN
    RETURN current_setting('app.is_admin', TRUE)::BOOLEAN;
EXCEPTION
    WHEN OTHERS THEN
        RETURN FALSE;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

COMMENT ON FUNCTION get_session_user_id() IS 'Set with: SET app.current_user_id = <user_id>';
COMMENT ON FUNCTION is_admin() IS 'Set with: SET app.is_admin = true';

-- 3) Enable RLS
ALTER TABLE users ENABLE ROW LEVEL SECURITY;
ALTER TABLE passkeys ENABLE ROW LEVEL SECURITY;
ALTER TABLE email_codes ENABLE ROW LEVEL SECURITY;
ALTER TABLE recovery_codes ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE trusted_devices ENABLE ROW LEVEL SECURITY;
ALTER TABLE security_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE oauth_identities ENABLE ROW LEVEL SECURITY;

-- 4) users policies
DROP POLICY IF EXISTS users_select_policy ON users;
CREATE POLICY users_select_policy ON users
    FOR SELECT
    USING (id = get_session_user_id() OR get_session_user_id() IS NULL);

DROP POLICY IF EXISTS users_update_policy ON users;
CREATE POLICY users_update_policy ON users
    FOR UPDATE
    USING (id = get_session_user_id());

-- Inserts and deletes (registration, account deletion) go through admin mode only.
DROP POLICY IF EXISTS users_admin_policy ON users;
CREATE POLICY users_admin_policy ON users
    FOR ALL
    USING (is_admin());

-- 5) passkeys policies
DROP POLICY IF EXISTS passkeys_select_policy ON passkeys;
CREATE POLICY passkeys_select_policy ON passkeys
    FOR SELECT
    USING (user_id = get_session_user_id() OR get_session_user_id() IS NULL);

DROP POLICY IF EXISTS passkeys_insert_policy ON passkeys;
CREATE POLICY passkeys_insert_policy ON passkeys
    FOR INSERT
    WITH CHECK (user_id = get_session_user_id());

DROP POLICY IF EXISTS passkeys_update_policy ON passkeys;
CREATE POLICY passkeys_update_policy ON passkeys
    FOR UPDATE
    USING (user_id = get_session_user_id());

DROP POLICY IF EXISTS passkeys_delete_policy ON passkeys;
CREATE POLICY passkeys_delete_policy ON passkeys
    FOR DELETE
    USING (user_id = get_session_user_id());

DROP POLICY IF EXISTS passkeys_admin_policy ON passkeys;
CREATE POLICY passkeys_admin_policy ON passkeys
    FOR ALL
    USING (is_admin());

-- 6) email_codes: only the server (admin mode) can touch one-time codes
DROP POLICY IF EXISTS email_codes_admin_policy ON email_codes;
CREATE POLICY email_codes_admin_policy ON email_codes
    FOR ALL
    USING (is_admin());

-- 7) recovery_codes and user_sessions: server (admin mode) only
DROP POLICY IF EXISTS recovery_codes_admin_policy ON recovery_codes;
CREATE POLICY recovery_codes_admin_policy ON recovery_codes
    FOR ALL
    USING (is_admin());

DROP POLICY IF EXISTS user_sessions_admin_policy ON user_sessions;
CREATE POLICY user_sessions_admin_policy ON user_sessions
    FOR ALL
    USING (is_admin());

-- 8) trusted_devices and security_events: server (admin mode) only
DROP POLICY IF EXISTS trusted_devices_admin_policy ON trusted_devices;
CREATE POLICY trusted_devices_admin_policy ON trusted_devices
    FOR ALL
    USING (is_admin());

DROP POLICY IF EXISTS security_events_admin_policy ON security_events;
CREATE POLICY security_events_admin_policy ON security_events
    FOR ALL
    USING (is_admin());

-- 9) oauth_identities: server (admin mode) only
DROP POLICY IF EXISTS oauth_identities_admin_policy ON oauth_identities;
CREATE POLICY oauth_identities_admin_policy ON oauth_identities
    FOR ALL
    USING (is_admin());