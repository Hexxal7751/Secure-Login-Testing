"""Admin tools, privacy/terms, installable app, scheduled cleanup and migrations."""
import ast
import io
import json
import os
import re
from datetime import datetime, timedelta

from PIL import Image

from helpers import A, Client, ROOT, loc, setup, signup


def _admin_with_stepup(env, name="root"):
    root = signup(env, name)
    c = root.client
    c.post("/admin/verify", token_from="/admin/verify", totp_code=root.code())
    return root


# ------------------------------------------------------------------ admin
def test_admin_can_open_a_users_history_and_events():
    env = setup()
    root = _admin_with_stepup(env)
    bob = signup(env, "bob")
    bob_id = env.one("SELECT id FROM users WHERE username = 'bob'")["id"]
    c = root.client
    page = c.get(f"/admin/users/{bob_id}").get_data(as_text=True)
    assert "bob" in page and "Sign-in history" in page and "Security events" in page and "Chrome on Android" in page
    assert "user_registration" in page and 'href="/admin/users/' in c.get("/admin").get_data(as_text=True)
    assert c.get("/admin/users/9999").status_code == 404
    assert bob.client.get(f"/admin/users/{bob_id}").status_code == 404                # not an admin
    assert env.one("SELECT COUNT(*) AS n FROM security_events WHERE event = 'admin_viewed_user'")["n"] == 1


def test_audit_log_export_is_a_csv_and_cannot_run_spreadsheet_formulas():
    env = setup()
    root = _admin_with_stepup(env)
    now = datetime.utcnow()
    env.db.execute("INSERT INTO security_events (at, event, level, user_id, ip, details) VALUES (?, 'evil', 'WARNING', 7, '1.2.3.4', ?)",
                   (now.isoformat(" "), '=HYPERLINK("http://evil","x")'))
    env.db.execute("INSERT INTO security_events (at, event, level, user_id, ip, details) VALUES (?, 'old_one', 'INFO', 8, '1.2.3.4', 'x')",
                   ((now - timedelta(days=100)).isoformat(" "),))
    env.db.commit()
    c = root.client
    r = c.get("/admin/export/events.csv?days=30")
    text = r.get_data(as_text=True)
    assert r.status_code == 200 and r.headers["Content-Type"].startswith("text/csv")
    assert "attachment" in r.headers["Content-Disposition"] and text.splitlines()[0] == "id,time_utc,event,level,user_id,ip,details"
    assert "'=HYPERLINK" in text and ",=HYPERLINK" not in text                           # formula neutralised
    assert "old_one" not in text and "old_one" in c.get("/admin/export/events.csv?days=365").get_data(as_text=True)
    only_user = c.get("/admin/export/events.csv?days=365&user=7").get_data(as_text=True)
    assert "evil" in only_user and "old_one" not in only_user
    assert Client().get("/admin/export/events.csv").status_code in (302, 404)             # needs sign-in
    assert env.one("SELECT COUNT(*) AS n FROM security_events WHERE event = 'audit_exported'")["n"] >= 2


def test_sentry_helpers_scrub_secrets_and_the_admin_test_button_reports_state():
    env = setup()
    root = _admin_with_stepup(env)
    event = {"request": {"data": {"password": "x"}, "cookies": {"session": "s"}, "query_string": "a=1",
                         "headers": {"Cookie": "s", "Authorization": "t", "Accept": "text/html"}}, "user": {"id": 1}}
    clean = A.scrub_sentry_event(event)
    assert "data" not in clean["request"] and "cookies" not in clean["request"] and "user" not in clean
    assert clean["request"]["headers"]["Cookie"] == "[removed]" and clean["request"]["headers"]["Accept"] == "text/html"
    c = root.client
    r = c.post("/admin/sentry-test", token_from="/admin")
    assert loc(r).endswith("/admin")
    assert b"Sentry is off" in c.get("/admin").data
    A._sentry_on = True
    c.post("/admin/sentry-test", token_from="/admin")
    assert b"Test error sent" in c.get("/admin").data


def test_status_json_has_a_simple_ok_flag_for_uptime_monitors():
    setup()
    body = json.loads(Client().get("/status.json").data)
    assert body["ok"] is True and body["status"] == "operational"


# ------------------------------------------------------------------ privacy, terms, installable app
def test_privacy_and_terms_pages_and_footer_links():
    setup()
    c = Client()
    privacy = c.get("/privacy").get_data(as_text=True)
    assert "Privacy Policy" in privacy and "180 days" in privacy and "bcrypt" in privacy and "Cloudflare Turnstile" in privacy
    assert "Terms of Use" in c.get("/terms").get_data(as_text=True)
    page = c.get("/").get_data(as_text=True)
    assert 'href="/privacy"' in page and 'href="/terms"' in page
    assert 'href="/terms"' in c.get("/register").get_data(as_text=True)


def test_the_site_can_be_installed_as_an_app():
    setup()
    c = Client()
    r = c.get("/manifest.webmanifest")
    assert r.headers["Content-Type"].startswith("application/manifest+json")
    manifest = json.loads(r.data)
    assert manifest["display"] == "standalone" and manifest["start_url"] == "/" and manifest["name"]
    sizes = {i["sizes"]: i for i in manifest["icons"]}
    assert {"192x192", "512x512"} <= set(sizes) and any(i["purpose"] == "maskable" for i in manifest["icons"])
    for icon in manifest["icons"]:
        r = c.get(icon["src"])
        assert r.status_code == 200 and r.headers["Content-Type"] == "image/png" and r.data[:8] == b"\x89PNG\r\n\x1a\n"
        assert Image.open(io.BytesIO(r.data)).size == tuple(int(x) for x in icon["sizes"].split("x")), icon
    apple = c.get("/icons/apple-touch-icon.png")
    assert Image.open(io.BytesIO(apple.data)).size == (180, 180) and c.get("/icons/nope.png").status_code == 404
    sw = c.get("/sw.js")
    body = sw.get_data(as_text=True)
    assert sw.headers["Content-Type"].startswith("application/javascript") and sw.headers["Cache-Control"] == "no-cache"
    assert sw.headers["Service-Worker-Allowed"] == "/" and "__VERSION__" not in body and "__URLS__" not in body
    assert '"/offline"' in body and "style.css?v=" in body
    assert 'req.mode === "navigate"' in body and "c.put(req" in body and body.count("c.put") == 1   # only /static is stored
    page = c.get("/").get_data(as_text=True)
    assert 'rel="manifest"' in page and "apple-touch-icon" in page
    assert "serviceWorker.register('/sw.js')" in open(os.path.join(ROOT, "static", "js", "app.js")).read()
    assert "You’re offline" in c.get("/offline").get_data(as_text=True)


# ------------------------------------------------------------------ scheduled cleanup
def test_cleanup_endpoint_needs_the_secret_and_removes_only_old_data():
    env = setup()
    alice = signup(env)
    c = Client()
    assert c.c.post("/tasks/cleanup").status_code == 404                       # not configured
    A.CRON_SECRET = "s3cret"
    assert c.c.post("/tasks/cleanup").status_code == 403
    assert c.c.post("/tasks/cleanup", headers={"Authorization": "Bearer nope"}).status_code == 403
    now = datetime.utcnow()
    old, recent = (now - timedelta(days=200)).isoformat(" "), (now - timedelta(days=1)).isoformat(" ")
    uid = env.one("SELECT id FROM users")["id"]
    for when, name in ((old, "old_event"), (recent, "recent_event")):
        env.db.execute("INSERT INTO security_events (at, event, level) VALUES (?, ?, 'INFO')", (when, name))
    env.db.execute("INSERT INTO user_sessions (id, user_id, created_at, last_seen, completed) VALUES ('oldsess', ?, ?, ?, 1)", (uid, (now - timedelta(days=120)).isoformat(" "), old))
    env.db.execute("INSERT INTO trusted_devices (user_id, token_hash, created_at, expires_at) VALUES (?, 'h1', ?, ?)", (uid, old, (now - timedelta(days=1)).isoformat(" ")))
    env.db.execute("INSERT INTO email_codes (user_id, purpose, email, code_hash, expires_at, created_at) VALUES (?, 'x', 'a@x.com', 'h', ?, ?)", (uid, old, (now - timedelta(days=3)).isoformat(" ")))
    env.db.execute("INSERT INTO users (username, email, email_verified, created_at) VALUES ('ghost', 'g@x.com', 0, ?)", ((now - timedelta(days=2)).isoformat(" "),))
    env.db.commit()
    r = c.c.post("/tasks/cleanup", headers={"Authorization": "Bearer s3cret"})
    assert r.status_code == 200
    deleted = r.get_json()["deleted"]
    assert deleted["security_events"] >= 1 and deleted["sessions"] == 1 and deleted["trusted_devices"] == 1
    assert deleted["email_codes"] == 1 and deleted["unfinished_accounts"] == 1
    events = [e["event"] for e in env.all("SELECT event FROM security_events")]
    assert "old_event" not in events and "recent_event" in events
    assert env.one("SELECT COUNT(*) AS n FROM users WHERE username = 'ghost'")["n"] == 0
    assert env.one("SELECT COUNT(*) AS n FROM users WHERE username = 'alice'")["n"] == 1   # real accounts stay


def test_retention_period_is_configurable():
    env = setup()
    now = datetime.utcnow()
    env.db.execute("INSERT INTO security_events (at, event, level) VALUES (?, 'twenty_days', 'INFO')", ((now - timedelta(days=20)).isoformat(" "),))
    env.db.commit()
    os.environ["EVENT_RETENTION_DAYS"] = "10"
    try:
        A.run_cleanup()
    finally:
        del os.environ["EVENT_RETENTION_DAYS"]
    assert "twenty_days" not in [e["event"] for e in env.all("SELECT event FROM security_events")]


# ------------------------------------------------------------------ migrations
def _revisions():
    found = {}
    folder = os.path.join(ROOT, "migrations", "versions")
    for name in sorted(os.listdir(folder)):
        if not name.endswith(".py"):
            continue
        tree = ast.parse(open(os.path.join(folder, name), encoding="utf-8").read())
        values = {t.targets[0].id: ast.literal_eval(t.value) for t in tree.body
                  if isinstance(t, ast.Assign) and isinstance(t.targets[0], ast.Name) and t.targets[0].id in ("revision", "down_revision")}
        funcs = {f.name for f in tree.body if isinstance(f, ast.FunctionDef)}
        found[values["revision"]] = (values["down_revision"], funcs, name)
    return found


def test_migrations_form_one_straight_line_with_upgrade_and_downgrade():
    revs = _revisions()
    assert len(revs) >= 2
    roots = [r for r, (down, _, _) in revs.items() if down is None]
    assert roots == ["0001_baseline"]
    children = {}
    for r, (down, funcs, name) in revs.items():
        assert {"upgrade", "downgrade"} <= funcs, name
        if down is not None:
            assert down in revs and down not in children, f"{name}: branch or missing parent"
            children[down] = r
    heads = [r for r in revs if r not in children]
    assert len(heads) == 1


def test_baseline_never_drops_data_and_every_statement_can_run_twice():
    text = open(os.path.join(ROOT, "migrations", "versions", "0001_baseline.py"), encoding="utf-8").read()
    ns = {}
    exec(compile(text.replace("from alembic import op", "op = None"), "baseline", "exec"), ns)
    for sql in ns["STATEMENTS"]:
        assert re.search(r"IF NOT EXISTS|DROP NOT NULL", sql), sql[:60]
    assert "DROP TABLE" not in text.upper().split("def downgrade")[0]


def test_startup_runs_migrations_and_survives_a_failure():
    setup()
    calls = []
    A.run_migrations = lambda: calls.append(1)
    A.init_db()
    assert calls == [1]
    A.run_migrations = lambda: (_ for _ in ()).throw(RuntimeError("database unreachable"))
    A.init_db()                                                                 # logs, does not crash


def test_migrations_can_be_switched_off_and_read_the_url_from_the_environment():
    import db_migrate
    os.environ["AUTO_MIGRATE"] = "false"
    try:
        assert db_migrate.run_migrations() is False
    finally:
        del os.environ["AUTO_MIGRATE"]
    ini = open(os.path.join(ROOT, "alembic.ini"), encoding="utf-8").read()
    assert re.search(r"^sqlalchemy.url\s*=\s*$", ini, re.M)                     # no password in the repo
    assert "SUPABASE_URL" in open(os.path.join(ROOT, "migrations", "env.py"), encoding="utf-8").read()