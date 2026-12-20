"""baseline: the schema exactly as the old startup code created it

Every statement is idempotent (IF NOT EXISTS), so a database that was already set up by the
old code adopts this revision without any change, and a brand-new database is built from scratch.

Revision ID: 0001_baseline
Revises:
"""
from alembic import op

revision = "0001_baseline"
down_revision = None
branch_labels = None
depends_on = None

STATEMENTS = [
    """CREATE TABLE IF NOT EXISTS users (
        id SERIAL PRIMARY KEY,
        username VARCHAR(100) UNIQUE NOT NULL,
        password TEXT,
        passkey_enabled BOOLEAN DEFAULT FALSE,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        failed_login_attempts INTEGER DEFAULT 0,
        account_locked_until TIMESTAMP
    )""",
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS secret TEXT",
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS last_login TIMESTAMP DEFAULT CURRENT_TIMESTAMP",
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS passkey_enabled BOOLEAN DEFAULT FALSE",
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS email TEXT",
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS email_verified BOOLEAN DEFAULT FALSE",
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS google_sub TEXT",
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS auth_provider VARCHAR(10) DEFAULT 'password'",
    "ALTER TABLE users ALTER COLUMN password DROP NOT NULL",
    "CREATE UNIQUE INDEX IF NOT EXISTS users_google_sub_key ON users (google_sub) WHERE google_sub IS NOT NULL",
    "CREATE UNIQUE INDEX IF NOT EXISTS users_email_verified_key ON users (lower(email)) WHERE email_verified",
    """CREATE TABLE IF NOT EXISTS passkeys (
        id SERIAL PRIMARY KEY,
        user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        credential_id TEXT UNIQUE NOT NULL,
        public_key TEXT NOT NULL,
        sign_count INTEGER DEFAULT 0,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )""",
    """CREATE TABLE IF NOT EXISTS email_codes (
        id SERIAL PRIMARY KEY,
        user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        purpose VARCHAR(20) NOT NULL,
        email TEXT NOT NULL,
        code_hash TEXT NOT NULL,
        expires_at TIMESTAMP NOT NULL,
        attempts INTEGER DEFAULT 0,
        used BOOLEAN DEFAULT FALSE,
        created_at TIMESTAMP NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS email_codes_user_idx ON email_codes (user_id, purpose)",
    "ALTER TABLE passkeys ADD COLUMN IF NOT EXISTS name TEXT",
    "ALTER TABLE passkeys ADD COLUMN IF NOT EXISTS last_used_at TIMESTAMP",
    """CREATE TABLE IF NOT EXISTS recovery_codes (
        id SERIAL PRIMARY KEY,
        user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        code_hash TEXT NOT NULL,
        used BOOLEAN DEFAULT FALSE,
        used_at TIMESTAMP,
        created_at TIMESTAMP NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS recovery_codes_user_idx ON recovery_codes (user_id)",
    """CREATE TABLE IF NOT EXISTS user_sessions (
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
    )""",
    "CREATE INDEX IF NOT EXISTS user_sessions_user_idx ON user_sessions (user_id, created_at)",
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS disabled BOOLEAN DEFAULT FALSE",
    """CREATE TABLE IF NOT EXISTS trusted_devices (
        id SERIAL PRIMARY KEY,
        user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        token_hash TEXT NOT NULL UNIQUE,
        device TEXT,
        ip TEXT,
        created_at TIMESTAMP NOT NULL,
        last_used TIMESTAMP,
        expires_at TIMESTAMP NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS trusted_devices_user_idx ON trusted_devices (user_id)",
    """CREATE TABLE IF NOT EXISTS security_events (
        id SERIAL PRIMARY KEY,
        at TIMESTAMP NOT NULL,
        event TEXT NOT NULL,
        level VARCHAR(10),
        user_id INTEGER,
        ip TEXT,
        details TEXT
    )""",
    "CREATE INDEX IF NOT EXISTS security_events_at_idx ON security_events (at)",
]


def upgrade():
    for sql in STATEMENTS:
        op.execute(sql)


def downgrade():
    # Intentionally empty: rolling back the baseline must never drop user data.
    pass