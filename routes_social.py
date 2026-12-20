"""GitHub and Microsoft sign-in: log in, create an account, link, unlink and confirm for deletion.

Identities are matched by the provider's account id, never by email. Microsoft's email claim is
treated as unverified (we send our own code), and a social sign-in is never merged into an existing
account just because the emails match: the owner links it from Account & security instead.
"""
from core import *  # noqa: F401,F403  (shared app, helpers and imports)

SOCIAL = {
    "github": {"auth_url": "https://github.com/login/oauth/authorize",
               "token_url": "https://github.com/login/oauth/access_token", "scope": "read:user user:email"},
    "microsoft": {"auth_url": "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
                  "token_url": "https://login.microsoftonline.com/common/oauth2/v2.0/token",
                  "scope": "openid email profile"},
}
MS_ISSUER = re.compile(r"^https://login\.microsoftonline\.com/[0-9a-fA-F-]{36}/v2\.0$")


def _redirect_uri(provider):
    return f"{ORIGIN}/auth/{provider}/callback"


def _http_json(url, data=None, headers=None):
    body = urllib.parse.urlencode(data).encode("utf-8") if data is not None else None
    req = urllib.request.Request(url, data=body, method="POST" if body is not None else "GET",
                                 headers={"User-Agent": HTTP_UA, "Accept": "application/json", **(headers or {})})
    with urllib.request.urlopen(req, timeout=8) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _jwt_claims(token):
    part = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode((part + "=" * (-len(part) % 4)).encode("utf-8")))


def social_identity(provider, code, nonce):
    """Exchange the code and return {"subject", "email", "verified"}. Raises on anything unexpected."""
    client_id, client_secret = SOCIAL_CLIENTS[provider]
    token = _http_json(SOCIAL[provider]["token_url"], {
        "client_id": client_id, "client_secret": client_secret, "code": code,
        "redirect_uri": _redirect_uri(provider), "grant_type": "authorization_code"})
    if provider == "github":
        auth = {"Authorization": f"Bearer {token['access_token']}", "X-GitHub-Api-Version": "2022-11-28"}
        user = _http_json("https://api.github.com/user", headers=auth)
        listed = _http_json("https://api.github.com/user/emails", headers=auth)
        good = [e for e in listed if e.get("verified")]
        primary = next((e for e in good if e.get("primary")), good[0] if good else None)
        return {"subject": str(user["id"]), "email": primary["email"].lower() if primary else None,
                "verified": bool(primary)}
    # Microsoft: OpenID Connect. The ID token arrives straight from Microsoft over HTTPS with our secret.
    claims = _jwt_claims(token["id_token"])
    ok = (claims.get("aud") == client_id and MS_ISSUER.match(str(claims.get("iss", "")))
          and float(claims.get("exp", 0)) > datetime.now().timestamp()
          and nonce and hmac.compare_digest(str(claims.get("nonce", "")), nonce) and claims.get("sub"))
    if not ok:
        raise ValueError("Microsoft ID token failed validation")
    return {"subject": str(claims["sub"]), "email": (claims.get("email") or "").strip().lower() or None,
            "verified": False}


@app.route("/auth/<provider>")
@limiter.limit("15 per minute")
def social_start(provider):
    if provider not in SOCIAL:
        abort(404)
    label = SOCIAL_LABELS[provider]
    if not social_enabled(provider):
        flash(f"{label} sign-in isn't set up on this server yet.", "error")
        return redirect(url_for("login"))
    intent = request.args.get("intent", "login")
    if intent not in ("login", "link", "delete"):
        intent = "login"
    if intent in ("link", "delete") and not (session.get("logged_in") and "passkey_verified" in session):
        return redirect(url_for("login"))
    if intent == "link" and not stepup_fresh():
        session["stepup_next"] = url_for("account")
        flash("Please confirm it's you with your passkey first.", "warning")
        return redirect(url_for("stepup"))

    state, nonce = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    session.update(s_state=state, s_nonce=nonce, s_intent=intent, s_provider=provider)
    params = {"client_id": SOCIAL_CLIENTS[provider][0], "redirect_uri": _redirect_uri(provider),
              "response_type": "code", "scope": SOCIAL[provider]["scope"], "state": state}
    if provider == "microsoft":
        params.update(nonce=nonce, response_mode="query", prompt="select_account")
    return redirect(f"{SOCIAL[provider]['auth_url']}?{urllib.parse.urlencode(params)}")


@app.route("/auth/<provider>/callback")
@limiter.limit("20 per minute")
def social_callback(provider):
    if provider not in SOCIAL:
        abort(404)
    intent = session.pop("s_intent", "login")
    state, nonce = session.pop("s_state", None), session.pop("s_nonce", None)
    expected = session.pop("s_provider", None)
    label = SOCIAL_LABELS[provider]
    back = {"delete": url_for("delete_account"), "link": url_for("account")}.get(intent, url_for("login"))

    if request.args.get("error"):
        flash(f"{label} sign-in was cancelled.", "warning")
        return redirect(back)
    code, returned = request.args.get("code", ""), request.args.get("state", "")
    if not (state and code and expected == provider and hmac.compare_digest(state, returned)):
        flash(f"{label} sign-in failed. Please try again.", "error")
        return redirect(url_for("login"))
    try:
        ident = social_identity(provider, code, nonce)
    except Exception:
        app.logger.exception("%s sign-in failed", provider)
        flash(f"{label} sign-in failed. Please try again.", "error")
        return redirect(back)
    subject, email = ident["subject"], ident["email"]
    found = get_identity(provider, subject)

    # ----- confirm the linked account before deleting the account ---------------------
    if intent == "delete":
        user = get_user_by_id(session["user_id"]) if session.get("user_id") else None
        flow = get_del_flow(user["id"]) if user else None
        if not (user and flow and found and found["user_id"] == user["id"]):
            flash(f"That {label} account doesn't match this account.", "error")
            return redirect(url_for("delete_account"))
        if "social" not in flow["done"]:
            flow["done"].append("social")
            save_del_flow(flow)
        return redirect(url_for("delete_account"))

    # ----- link to the account that is signed in right now ---------------------------
    if intent == "link":
        user = get_user_by_id(session["user_id"]) if (session.get("user_id") and "passkey_verified" in session) else None
        if not user or not session_ok() or not stepup_fresh():
            return redirect(url_for("login"))
        if found:
            flash(f"That {label} account is already linked to " + ("this account." if found["user_id"] == user["id"]
                                                               else "another account."), "error")
            return redirect(url_for("account"))
        if any(i["provider"] == provider for i in list_identities(user["id"])):
            flash(f"A {label} account is already linked.", "warning")
            return redirect(url_for("account"))
        try:
            add_identity(user["id"], provider, subject, email)
        except pg_errors.UniqueViolation:
            flash(f"That {label} account is already linked to another account.", "error")
            return redirect(url_for("account"))
        send_alert(user.get("email"), f"{label} account linked", f"A {label} account was linked to your account.")
        log_event("social_linked", {"user_id": user["id"], "provider": provider}, "WARNING")
        flash(f"{label} account linked.", "success")
        return redirect(url_for("account"))

    # ----- sign in / sign up ------------------------------------------------------------
    if found:
        user = get_user_by_id(found["user_id"])
        if not user:
            flash(f"{label} sign-in failed. Please try again.", "error")
            return redirect(url_for("login"))
        if user.get("disabled"):
            log_event("login_blocked_disabled", {"user_id": user["id"]}, "WARNING")
            flash("This account has been disabled. Contact the administrator.", "error")
            return redirect(url_for("login"))
        start_login_session(user, provider)
        log_event("login_success", {"user_id": user["id"], "method": provider})
        return redirect(url_for(next_step(user)))

    if email and ident["verified"] and get_user_by_verified_email(email):
        flash(f"An account with this email already exists. Sign in to it, then link {label} "
              "from Account & security.", "warning")
        return redirect(url_for("login"))
    session.clear()
    session["pending_social"] = {"provider": provider, "subject": subject, "email": email,
                                 "verified": bool(ident["verified"]), "t": utcnow().isoformat()}
    flash(f"{label} confirmed who you are. Pick a username to finish creating your account.", "success")
    return redirect(url_for("register_social"))


def get_pending_social():
    pending = session.get("pending_social")
    try:
        if pending and utcnow() - datetime.fromisoformat(pending["t"]) < PENDING_GOOGLE_TTL:
            return pending
    except Exception:
        pass
    session.pop("pending_social", None)
    return None


@app.route("/register/social", methods=["GET", "POST"])
@limiter.limit("10 per minute", methods=["POST"])
def register_social():
    pending = get_pending_social()
    if not pending:
        flash("Your sign-in expired. Please try again.", "warning")
        return redirect(url_for("login"))
    provider = pending["provider"]
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        if not validate_csrf_token():
            error = "Invalid request. Please try again."
        elif not USERNAME_REGEX.match(username):
            error = "Invalid username format!"
        elif get_user(username):
            error = "Username already taken!"
        else:
            try:
                row = db_run(
                    "INSERT INTO users (username, password, email, email_verified, auth_provider) "
                    "VALUES (%s, NULL, %s, %s, %s) RETURNING id",
                    (username, pending["email"], pending["verified"], provider), fetch="one", admin=True)
                add_identity(row["id"], provider, pending["subject"], pending["email"])
            except pg_errors.UniqueViolation:
                row = None
                error = "Username already taken, or this account is already registered."
            if row:
                log_event("user_registration", {"user_id": row["id"], "method": provider})
                start_login_session({"id": row["id"], "username": username}, provider)
                if pending["email"] and not pending["verified"]:
                    ok, msg = issue_email_code(row["id"], "register", pending["email"])
                    if not ok:
                        flash(msg, "error")
                    return redirect(url_for("verify_email_page"))
                return redirect(url_for("setup_totp"))
    return render_template("choose_username.html", error=error, masked_email=mask_email(pending["email"]),
                           provider_label=SOCIAL_LABELS[provider], form_action=url_for("register_social"),
                           csrf_token=generate_csrf_token())


@app.route("/account/social/<provider>/unlink", methods=["POST"])
@login_required
@two_factor_required
@passkey_verified_required
@stepup_required("account")
def social_unlink(provider):
    if provider not in SOCIAL:
        abort(404)
    user = get_user_by_id(session["user_id"])
    if not user:
        return redirect(url_for("login"))
    label = SOCIAL_LABELS[provider]
    linked = any(i["provider"] == provider for i in list_identities(user["id"]))
    if not validate_csrf_token():
        flash("Invalid request. Please try again.", "error")
    elif not linked:
        flash(f"No {label} account is linked.", "warning")
    elif login_methods(user) <= 1:
        flash(f"{label} is your only way to sign in, so it can't be unlinked.", "error")
    else:
        remove_identity(user["id"], provider)
        send_alert(user.get("email"), f"{label} account unlinked", f"The {label} account was unlinked from your account.")
        log_event("social_unlinked", {"user_id": user["id"], "provider": provider}, "WARNING")
        flash(f"{label} account unlinked.", "success")
    return redirect(url_for("account"))


# END OF routes_social.py