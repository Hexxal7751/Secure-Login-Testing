"""Public pages (privacy, terms, offline), the installable-app files and the scheduled cleanup call."""
from core import *  # noqa: F401,F403  (shared app, helpers and imports)
from icons import SIZES, render_icon

CRON_SECRET = _clean_env(os.getenv("CRON_SECRET"))

SERVICE_WORKER = """// Secure Login Testing: keeps the app shell and styles available offline.
// Pages that contain your account are never stored.
const CACHE = "slt-__VERSION__";
const PRECACHE = __URLS__;
self.addEventListener("install", (event) => {
  event.waitUntil(caches.open(CACHE).then((c) => c.addAll(PRECACHE)).then(() => self.skipWaiting()));
});
self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});
self.addEventListener("fetch", (event) => {
  const req = event.request;
  if (req.method !== "GET") return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  if (req.mode === "navigate") {
    event.respondWith(fetch(req).catch(() => caches.match("/offline")));
    return;
  }
  if (url.pathname.startsWith("/static/")) {
    event.respondWith(
      caches.match(req).then((hit) => hit || fetch(req).then((res) => {
        const copy = res.clone();
        caches.open(CACHE).then((c) => c.put(req, copy));
        return res;
      }))
    );
  }
});
"""


@app.route("/privacy")
def privacy():
    return render_template("privacy.html", event_days=os.getenv("EVENT_RETENTION_DAYS", "180"),
                           session_days=os.getenv("SESSION_RETENTION_DAYS", "90"))


@app.route("/terms")
def terms():
    return render_template("terms.html")


@app.route("/offline")
def offline():
    return render_template("offline.html")


@app.route("/manifest.webmanifest")
def manifest():
    data = {
        "name": "Secure Login Testing", "short_name": "Secure Login", "start_url": "/", "scope": "/",
        "display": "standalone", "background_color": "#07050f", "theme_color": "#7c3aed",
        "description": "Sign in with passkeys, an authenticator app and more.",
        "icons": [
            {"src": url_for("app_icon", name="icon-192"), "sizes": "192x192", "type": "image/png", "purpose": "any"},
            {"src": url_for("app_icon", name="icon-512"), "sizes": "512x512", "type": "image/png", "purpose": "any"},
            {"src": url_for("app_icon", name="icon-maskable-512"), "sizes": "512x512", "type": "image/png", "purpose": "maskable"},
        ],
    }
    response = make_response(json.dumps(data))
    response.headers["Content-Type"] = "application/manifest+json"
    response.headers["Cache-Control"] = "public, max-age=3600"
    return response


@app.route("/icons/<name>.png")
def app_icon(name):
    data = render_icon(name) if name in SIZES else None
    if data is None:
        abort(404)
    response = make_response(data)
    response.headers["Content-Type"] = "image/png"
    response.headers["Cache-Control"] = "public, max-age=86400"
    return response


@app.route("/sw.js")
def service_worker():
    urls = ["/offline", asset_url("css/style.css"), asset_url("js/app.js")]
    version = hashlib.sha1("|".join(urls).encode("utf-8"), usedforsecurity=False).hexdigest()[:10]
    body = SERVICE_WORKER.replace("__VERSION__", version).replace("__URLS__", json.dumps(urls))
    response = make_response(body)
    response.headers["Content-Type"] = "application/javascript; charset=utf-8"
    response.headers["Cache-Control"] = "no-cache"          # the browser re-checks the worker on every visit
    response.headers["Service-Worker-Allowed"] = "/"
    return response


@app.route("/tasks/cleanup", methods=["POST"])
@limiter.limit("10 per hour")
def cleanup_task():
    """Called once a day by .github/workflows/cleanup.yml with `Authorization: Bearer <CRON_SECRET>`."""
    if not CRON_SECRET:
        abort(404)
    given = request.headers.get("Authorization", "")
    if not hmac.compare_digest(given, f"Bearer {CRON_SECRET}"):
        log_event("cleanup_denied", {}, "WARNING")
        abort(403)
    return jsonify({"ok": True, "deleted": run_cleanup()})


# END OF routes_pages.py