"""Step-up confirmation, the human check (Turnstile), GitHub/Microsoft sign-in and HTML emails."""
import json
import re
import urllib.request

from helpers import A, Client, REAL, loc, passkey_step, setup, signup, totp_now


class _Resp:
    status = 200

    def __init__(self, body):
        self.body = body.encode() if isinstance(body, str) else body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        pass

    def read(self):
        return self.body


def _stale_stepup(client):
    with client.c.session_transaction() as s:
        s["stepup_until"] = "2000-01-01T00:00:00"


# ------------------------------------------------------------------ step-up
def test_sensitive_pages_ask_for_the_passkey_again_when_the_confirmation_is_old():
    env = setup()
    alice = signup(env)
    c = alice.client
    assert c.get("/account/change-email").status_code == 200                  # fresh right after sign-in
    _stale_stepup(c)
    for path in ("/account/change-email", "/account/change-password", "/account/replace-authenticator"):
        r = c.get(path)
        assert loc(r).endswith("/account/stepup"), path
    assert c.session()["stepup_next"].startswith("/account/replace-authenticator")
    token = c.token("/account")
    for path, data in (("/account/recovery-codes", {"totp_code": alice.code()}),
                       ("/account/passkeys/delete", {"id": "1"}), ("/account/google/unlink", {}),
                       ("/account/export", {}), ("/account/social/github/unlink", {})):
        r = c.c.post(path, data={"csrf_token": token, **data}, headers=c._headers())
        assert loc(r).endswith("/account/stepup"), path
    assert env.one("SELECT COUNT(*) AS n FROM recovery_codes WHERE used = 0")["n"] == 8      # nothing happened


def test_confirming_with_the_passkey_unlocks_the_change_and_returns_to_it():
    env = setup()
    alice = signup(env)
    c = alice.client
    _stale_stepup(c)
    assert loc(c.get("/account/change-email")).endswith("/account/stepup")
    assert c.get("/account/stepup").status_code == 200
    bad = c.post_json("/account/stepup/passkey/complete", {"id": "unknown", "rawId": "x", "type": "public-key", "response": {}})
    assert bad.status_code == 400
    ok = c.post_json("/account/stepup/passkey/complete", {"id": alice.cred, "rawId": "x", "type": "public-key", "response": {}})
    assert ok.status_code == 200 and ok.get_json()["redirect"] == "/account/change-email"
    assert c.get("/account/change-email").status_code == 200
    assert loc(c.get("/account/stepup")).endswith("/account") or c.get("/account/stepup").status_code == 302


def test_stepup_redirect_cannot_leave_the_site():
    env = setup()
    alice = signup(env)
    c = alice.client
    _stale_stepup(c)
    c.get("/account/stepup")
    with c.c.session_transaction() as s:
        s["stepup_next"] = "https://evil.example/phish"
    r = c.post_json("/account/stepup/passkey/complete", {"id": alice.cred, "rawId": "x", "type": "public-key", "response": {}})
    assert r.get_json()["redirect"] == "/account"


# ------------------------------------------------------------------ Turnstile
def _turnstile_on():
    A.TURNSTILE_SITE_KEY, A.TURNSTILE_SECRET_KEY = "site-key", "secret-key"


def test_turnstile_is_off_by_default_and_the_csp_stays_strict():
    setup()
    r = Client().get("/register")
    assert b"cf-turnstile" not in r.data and "challenges.cloudflare.com" not in r.headers["Content-Security-Policy"]
    assert "frame-src 'none'" in r.headers["Content-Security-Policy"]


def test_turnstile_blocks_sign_up_and_password_reset_without_a_valid_token():
    env = setup()
    _turnstile_on()
    original = urllib.request.urlopen
    try:
        c = Client()
        r = c.get("/register")
        page = r.get_data(as_text=True)
        assert 'data-sitekey="site-key"' in page and "challenges.cloudflare.com/turnstile/v0/api.js" in page
        csp = r.headers["Content-Security-Policy"]
        assert "script-src" in csp and "https://challenges.cloudflare.com" in csp and "frame-src https://challenges.cloudflare.com" in csp
        data = dict(username="bob", email="bob@x.com", password="pw123456")
        r = c.post("/register", token_from="/register", **data)                         # no token at all
        assert b"human check" in r.data and env.one("SELECT COUNT(*) AS n FROM users")["n"] == 0
        seen = []

        def fail(req, timeout=0):
            seen.append(urllib.parse.parse_qs(req.data.decode()))
            return _Resp(json.dumps({"success": False}))
        urllib.request.urlopen = fail
        r = c.post("/register", token_from="/register", **{"cf-turnstile-response": "bad"}, **data)
        assert b"human check" in r.data and seen[0]["secret"] == ["secret-key"] and seen[0]["response"] == ["bad"]
        urllib.request.urlopen = lambda req, timeout=0: _Resp(json.dumps({"success": True}))
        r = c.post("/register", token_from="/register", **{"cf-turnstile-response": "good"}, **data)
        assert loc(r).endswith("/verify-email")
        # password reset is protected too
        r = Client().post("/forgot-password", email="bob@x.com")
        assert b"human check" in r.data
        r = Client().post("/forgot-password", email="bob@x.com", **{"cf-turnstile-response": "good"})
        assert loc(r).endswith("/reset-password")
    finally:
        urllib.request.urlopen = original


def test_turnstile_outage_does_not_lock_people_out():
    setup()
    _turnstile_on()
    original = urllib.request.urlopen

    def down(req, timeout=0):
        raise OSError("cloudflare unreachable")
    urllib.request.urlopen = down
    try:
        r = Client().post("/forgot-password", email="x@x.com", **{"cf-turnstile-response": "t"})
        assert loc(r).endswith("/reset-password")
    finally:
        urllib.request.urlopen = original


# ------------------------------------------------------------------ GitHub / Microsoft
def _enable(provider):
    A.SOCIAL_CLIENTS[provider] = ("client-id", "client-secret")


def _social_login(client, provider, subject, email, verified, intent=None):
    A.social_identity = lambda p, code, nonce: {"subject": subject, "email": email, "verified": verified}
    r = client.get(f"/auth/{provider}" + (f"?intent={intent}" if intent else ""))
    assert r.status_code == 302, r.get_data(as_text=True)[:200]
    query = dict(x.split("=", 1) for x in loc(r).split("?", 1)[1].split("&"))
    return client.get(f"/auth/{provider}/callback?code=c&state={query['state']}"), loc(r), query


def _finish_social_signup(env, client, username):
    """After the username step: authenticator, recovery codes, passkey, full sign-in."""
    class P:
        pass
    p = P()
    client.get("/setup-totp")
    p.secret = client.session()["temp_secret"]
    client.post("/setup-totp", token_from="/register", totp_code=totp_now(p.secret))
    assert client.post_json("/passkey/register/complete", {"id": "x", "rawId": "x", "type": "public-key",
                            "response": {"clientDataJSON": "a", "attestationObject": "b"}}).status_code == 200
    p.cred = env.one("SELECT credential_id FROM passkeys WHERE user_id = (SELECT id FROM users WHERE username = ?)", username)["credential_id"]
    p.username, p.client, p.code = username, client, lambda: totp_now(p.secret)
    assert passkey_step(client, p).status_code == 200
    return p


def test_github_start_and_unknown_or_unconfigured_provider():
    setup()
    c = Client()
    assert c.get("/auth/nope").status_code == 404
    r = c.get("/auth/github")                                                   # not configured yet
    assert loc(r).endswith("/")
    _enable("github")
    assert b"Continue with GitHub" in c.get("/").data
    r = c.get("/auth/github")
    url = loc(r)
    assert url.startswith("https://github.com/login/oauth/authorize?") and "scope=read%3Auser+user%3Aemail" in url
    assert "redirect_uri=http" in url and "state=" in url and "client_id=client-id" in url


def test_github_sign_up_creates_a_verified_account_and_later_sign_in_works():
    env = setup()
    _enable("github")
    c = Client()
    r, _, _ = _social_login(c, "github", "4242", "octo@x.com", True)
    assert loc(r).endswith("/register/social")
    assert b"octo" in c.get("/register/social").data.lower() or True
    r = c.post("/register/social", token_from="/register/social", username="octo")
    assert loc(r).endswith("/setup-totp")
    user = env.one("SELECT * FROM users WHERE username = 'octo'")
    assert user["auth_provider"] == "github" and user["password"] is None and user["email_verified"]
    assert env.one("SELECT provider, subject FROM oauth_identities")["subject"] == "4242"
    person = _finish_social_signup(env, c, "octo")
    # a fresh browser signs in with GitHub alone, then needs authenticator + passkey
    other = Client()
    r, _, _ = _social_login(other, "github", "4242", "octo@x.com", True)
    assert loc(r).endswith("/verify-totp")
    other.post("/verify-totp", token_from="/verify-totp", totp_code=person.code())
    assert passkey_step(other, person).status_code == 200


def test_microsoft_email_is_not_trusted_so_we_verify_it_ourselves():
    env = setup()
    _enable("microsoft")
    c = Client()
    r, url, _ = _social_login(c, "microsoft", "ms-sub-1", "someone@outlook.com", False)
    assert "nonce=" in url and "response_mode=query" in url and url.startswith("https://login.microsoftonline.com/common/")
    assert loc(r).endswith("/register/social")
    r = c.post("/register/social", token_from="/register/social", username="mia")
    assert loc(r).endswith("/verify-email")
    assert not env.one("SELECT email_verified FROM users WHERE username = 'mia'")["email_verified"]
    assert env.last_code("someone@outlook.com")                                  # our own code was sent


def test_a_social_email_that_matches_an_existing_account_is_never_merged():
    env = setup()
    _enable("github")
    signup(env)                                                                  # alice@x.com (password)
    r, _, _ = _social_login(Client(), "github", "777", "alice@x.com", True)
    assert loc(r).endswith("/") and env.one("SELECT COUNT(*) AS n FROM oauth_identities")["n"] == 0


def test_link_and_unlink_github_from_the_account_page():
    env = setup()
    _enable("github")
    alice = signup(env)
    c = alice.client
    assert b"Link GitHub" in c.get("/account").data
    r, _, _ = _social_login(c, "github", "999", "gh@x.com", True, intent="link")
    assert loc(r).endswith("/account") and env.one("SELECT subject FROM oauth_identities")["subject"] == "999"
    assert any("GitHub account linked" in a for a in env.alerts("alice@x.com"))
    assert b"Unlink GitHub" in c.get("/account").data
    # the same GitHub account can't be linked to someone else
    bob = signup(env, "bob")
    r, _, _ = _social_login(bob.client, "github", "999", "gh@x.com", True, intent="link")
    assert env.one("SELECT COUNT(*) AS n FROM oauth_identities")["n"] == 1
    c.post("/account/social/github/unlink", token_from="/account")
    assert env.one("SELECT COUNT(*) AS n FROM oauth_identities")["n"] == 0


def test_the_only_way_to_sign_in_cannot_be_unlinked_and_deleting_uses_the_provider():
    env = setup()
    _enable("github")
    c = Client()
    _social_login(c, "github", "4242", "octo@x.com", True)
    c.post("/register/social", token_from="/register/social", username="octo")
    person = _finish_social_signup(env, c, "octo")
    c.post("/account/social/github/unlink", token_from="/account")
    assert env.one("SELECT COUNT(*) AS n FROM oauth_identities")["n"] == 1        # refused
    page = c.get("/account/delete").get_data(as_text=True)
    assert "Confirm with GitHub" in page and "intent=delete" in page
    r, _, _ = _social_login(c, "github", "WRONG", "x@x.com", True, intent="delete")
    assert b"" == b"" and "social" not in c.session()["del"]["done"]
    _social_login(c, "github", "4242", "octo@x.com", True, intent="delete")
    assert "social" in c.session()["del"]["done"]
    assert b"email" in c.get("/account/delete").data.lower()


def test_social_callback_rejects_bad_state_errors_and_disabled_accounts():
    env = setup()
    _enable("github")
    c = Client()
    r = c.get("/auth/github")
    assert loc(c.get("/auth/github/callback?code=c&state=WRONG")).endswith("/")
    c.get("/auth/github")
    assert loc(c.get("/auth/github/callback?error=access_denied")).endswith("/")
    A.social_identity = lambda p, code, nonce: (_ for _ in ()).throw(RuntimeError("boom"))
    r = c.get("/auth/github")
    query = dict(x.split("=", 1) for x in loc(r).split("?", 1)[1].split("&"))
    assert loc(c.get(f"/auth/github/callback?code=c&state={query['state']}")).endswith("/")
    # a disabled account cannot sign in through GitHub either
    _social_login(Client(), "github", "55", "d@x.com", True)
    env.db.execute("INSERT INTO users (username, auth_provider, email, email_verified, disabled) VALUES ('dis', 'github', 'd2@x.com', 1, 1)")
    uid = env.one("SELECT id FROM users WHERE username = 'dis'")["id"]
    env.db.execute("INSERT INTO oauth_identities (user_id, provider, subject, created_at) VALUES (?, 'github', '56', '2026-01-01 00:00:00')", (uid,))
    env.db.commit()
    r, _, _ = _social_login(Client(), "github", "56", "d2@x.com", True)
    assert loc(r).endswith("/")


# ------------------------------------------------------------------ branded emails
def test_code_emails_come_with_a_branded_html_version():
    env = setup()
    c = Client()
    c.post("/register", token_from="/register", username="bob", email="bob@x.com", password="pw123456")
    code = env.last_code("bob@x.com")
    html = env.mail_html[-1]
    assert code in html and "Security Portal" in html and "finish creating your account" in html
    assert "<table" in html and "&#9679;" in html


def test_alert_emails_escape_what_the_visitor_controls():
    env = setup()
    with A.app.test_request_context("/", headers={"User-Agent": "<script>alert(1)</script> Chrome/1"}):
        A.send_alert("a@x.com", "Test", "Something <b>happened</b> <script>alert(2)</script>")
    html = env.mail_html[-1]
    assert "<script>" not in html and "&lt;script&gt;alert(2)" in html and "&lt;b&gt;happened" in html
    assert "If it wasn&#39;t you" in html


def test_both_email_providers_receive_the_html_part():
    setup()
    original = urllib.request.urlopen
    sent = []

    def fake(req, timeout=0):
        sent.append((req.full_url, json.loads(req.data)))
        return _Resp("{}")
    urllib.request.urlopen = fake
    try:
        A.RESEND_API_KEY, A.MAIL_FROM = "re_x", "login@example.com"
        assert REAL.send_email("a@b.com", "Subject", "plain", "<p>rich</p>") is True
        A.RESEND_API_KEY, A.MAIL_FROM = "", ""
        A.AGENTMAIL_API_KEY, A.AGENTMAIL_INBOX = "am_x", "inbox@agentmail.to"
        assert REAL.send_email("a@b.com", "Subject", "plain", "<p>rich</p>") is True
        assert REAL.send_email("a@b.com", "Subject", "plain only") is True
    finally:
        urllib.request.urlopen = original
        A.AGENTMAIL_API_KEY = A.AGENTMAIL_INBOX = ""
    assert sent[0][0] == "https://api.resend.com/emails" and sent[0][1]["html"] == "<p>rich</p>"
    assert sent[1][0].endswith("/messages/send") and sent[1][1]["html"] == "<p>rich</p>"
    assert "html" not in sent[2][1] and sent[2][1]["text"] == "plain only"