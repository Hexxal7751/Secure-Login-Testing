"""Checks the database layer against a REAL Postgres (used by the 'migrations' job in CI).

    SUPABASE_URL=postgresql://... FLASK_PASS=x python scripts/db_smoke.py
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.environ.setdefault("FLASK_PASS", "ci-secret")
os.environ.setdefault("GEOIP", "off")

import core  # noqa: E402  (importing the app also runs the migrations)

tables = {r["table_name"] for r in core.db_run(
    "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'", fetch="all", admin=True)}
need = {"users", "passkeys", "email_codes", "recovery_codes", "user_sessions", "trusted_devices",
        "security_events", "oauth_identities", "alembic_version"}
assert need <= tables, f"missing tables: {need - tables}"
cols = {r["column_name"] for r in core.db_run(
    "SELECT column_name FROM information_schema.columns WHERE table_name = 'users'", fetch="all", admin=True)}
assert {"disabled", "google_sub", "email_verified", "auth_provider"} <= cols, cols

# one round trip per query, with the security context set for that transaction only
assert core.db_run("SELECT current_setting('app.is_admin', true) AS v", fetch="one", admin=True)["v"] == "true"
assert core.db_run("SELECT current_setting('app.current_user_id', true) AS v", fetch="one", user_id=5)["v"] == "5"
leak = core.db_run("SELECT current_setting('app.is_admin', true) AS v", fetch="one", user_id=5)["v"]
assert leak in (None, ""), f"admin context leaked into a user query: {leak!r}"

# writes, RETURNING and batches
row = core.db_run("INSERT INTO users (username, password, email, email_verified) VALUES (%s, NULL, %s, FALSE) RETURNING id",
                  ("ci_user", "ci@example.com"), fetch="one", admin=True)
core.db_batch([("UPDATE users SET disabled = TRUE WHERE id = %s", (row["id"],)),
               ("INSERT INTO oauth_identities (user_id, provider, subject, created_at) VALUES (%s, 'github', 'ci-1', NOW())", (row["id"],))])
assert core.db_run("SELECT disabled FROM users WHERE id = %s", (row["id"],), fetch="one", admin=True)["disabled"] is True
try:                                                    # a failing batch must change nothing
    core.db_batch([("UPDATE users SET disabled = FALSE WHERE id = %s", (row["id"],)),
                   ("INSERT INTO oauth_identities (user_id, provider, subject, created_at) VALUES (%s, 'github', 'ci-1', NOW())", (row["id"],))])
    raise SystemExit("duplicate identity was accepted")
except core.pg_errors.UniqueViolation:
    pass
assert core.db_run("SELECT disabled FROM users WHERE id = %s", (row["id"],), fetch="one", admin=True)["disabled"] is True
core.delete_user_everything(row["id"])
assert core.db_run("SELECT COUNT(*) AS n FROM users WHERE username = 'ci_user'", fetch="one", admin=True)["n"] == 0

# the whole app on the real database
client = core.app.test_client()
body = client.get("/status.json").get_json()
assert body["ok"] is True, body
print("database smoke test passed")