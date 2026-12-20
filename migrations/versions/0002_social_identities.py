"""linked sign-in accounts (GitHub, Microsoft) and a few indexes for cleanup and the admin pages

Revision ID: 0002_social_identities
Revises: 0001_baseline
"""
from alembic import op

revision = "0002_social_identities"
down_revision = "0001_baseline"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("""CREATE TABLE IF NOT EXISTS oauth_identities (
        id SERIAL PRIMARY KEY,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        provider VARCHAR(20) NOT NULL,
        subject TEXT NOT NULL,
        email TEXT,
        created_at TIMESTAMP NOT NULL,
        UNIQUE (provider, subject)
    )""")
    op.execute("CREATE INDEX IF NOT EXISTS oauth_identities_user_idx ON oauth_identities (user_id)")
    op.execute("CREATE INDEX IF NOT EXISTS security_events_user_idx ON security_events (user_id, at)")
    op.execute("CREATE INDEX IF NOT EXISTS trusted_devices_expires_idx ON trusted_devices (expires_at)")


def downgrade():
    op.execute("DROP INDEX IF EXISTS trusted_devices_expires_idx")
    op.execute("DROP INDEX IF EXISTS security_events_user_idx")
    op.execute("DROP TABLE IF EXISTS oauth_identities")