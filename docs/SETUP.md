# Setup guide for the new features

Do the parts in order. Everything marked **optional** can be skipped; the site keeps working without it.

## 1. Deploy the update

1. Copy all files into the repository (keep the folder layout) and commit.
2. Render redeploys. The first start runs the database migrations automatically. In Render → Logs you should see
   `Running upgrade  -> 0001_baseline` and `Running upgrade 0001_baseline -> 0002_social_identities`.
3. Your existing database is adopted without changes: the baseline only uses `IF NOT EXISTS`.
4. Open `/status` and check **Database: Operational**.

Migrations later on:

```bash
alembic revision -m "add something"      # creates migrations/versions/xxxx_add_something.py
# edit upgrade() and downgrade() with op.execute("...SQL...")
alembic upgrade head                      # apply          (the app also does this on start)
alembic downgrade -1                      # undo the last one
alembic current                           # where the database is
```

Set `AUTO_MIGRATE=false` in Render if you prefer to run `alembic upgrade head` yourself before deploying.
GitHub Actions tests every migration on a real Postgres before you merge.

## 2. GitHub repository settings (Dependabot and CodeQL)

1. Repository → **Settings → Code security** (or "Advanced Security").
2. Turn **on**: *Dependency graph*, *Dependabot alerts*, *Dependabot security updates*, *Secret scanning* (and *Push protection*).
3. *Code scanning*: the file `.github/workflows/codeql.yml` already runs CodeQL. Open the **Security** tab → **Code scanning** after the first run.
4. `.github/dependabot.yml` makes Dependabot open one pull request per week for Python packages and one for GitHub Actions. Merge them when the **tests** check is green.

## 3. Repository secrets (Settings → Secrets and variables → Actions → New repository secret)

| Secret | Value | Used by |
| --- | --- | --- |
| `SITE_URL` | `https://sltesting.onrender.com` (no trailing slash) | cleanup job |
| `CRON_SECRET` | a long random string (same as in Render) | cleanup job |
| `BACKUP_DATABASE_URL` | Supabase **Session pooler** connection string (port 5432) | backup job |
| `BACKUP_PASSPHRASE` | a long random passphrase you keep in a password manager | backup job |

Make a random value with: `python -c "import secrets; print(secrets.token_urlsafe(40))"`

## 4. Render environment variables

Add what you use, then save (Render redeploys).

| Variable | Needed for | Notes |
| --- | --- | --- |
| `CRON_SECRET` | scheduled cleanup | same value as the GitHub secret |
| `TURNSTILE_SITE_KEY`, `TURNSTILE_SECRET_KEY` | human check | part 5 |
| `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET` | GitHub sign-in | part 6 |
| `MICROSOFT_CLIENT_ID`, `MICROSOFT_CLIENT_SECRET` | Microsoft sign-in | part 7 |
| `SENTRY_DSN` | error reports | part 8 |
| `STEPUP_MINUTES` | optional | how long a passkey confirmation lasts (default 5) |
| `EVENT_RETENTION_DAYS`, `SESSION_RETENTION_DAYS` | optional | defaults 180 and 90 |
| `AUTO_MIGRATE` | optional | `false` = run migrations yourself |

## 5. Cloudflare Turnstile (optional, recommended)

1. Create a free Cloudflare account → **Turnstile** → **Add widget**.
2. Hostname: `sltesting.onrender.com`. Widget mode: **Managed**.
3. Copy the **Site key** and **Secret key** into `TURNSTILE_SITE_KEY` and `TURNSTILE_SECRET_KEY` in Render.
4. Open the Register and Forgot password pages: you should see the Cloudflare box. Leave the variables empty to switch it off.

## 6. GitHub sign-in (optional)

1. GitHub → **Settings → Developer settings → OAuth Apps → New OAuth App**.
2. Homepage URL: `https://sltesting.onrender.com`.
3. **Authorization callback URL:** `https://sltesting.onrender.com/auth/github/callback`
4. Register, then **Generate a new client secret**. Put the Client ID and secret in `GITHUB_CLIENT_ID` / `GITHUB_CLIENT_SECRET`.

## 7. Microsoft sign-in (optional)

1. Go to **entra.microsoft.com** (or portal.azure.com) → **App registrations → New registration**.
2. Name it, and choose **Accounts in any organizational directory and personal Microsoft accounts**.
3. Redirect URI: platform **Web**, value `https://sltesting.onrender.com/auth/microsoft/callback`.
4. After creating it copy **Application (client) ID** into `MICROSOFT_CLIENT_ID`.
5. **Certificates & secrets → New client secret**. Copy the secret **Value** (not the ID) into `MICROSOFT_CLIENT_SECRET`. It is shown only once, and it expires (pick 24 months and note the date).

## 8. Sentry error tracking (optional)

1. Create a free account at sentry.io → **Create project** → platform **Flask**.
2. Copy the **DSN** into `SENTRY_DSN` in Render and redeploy.
3. Sign in as an admin → **Admin → Send a test error to Sentry**. It should appear in Sentry within a minute.
4. Form data, cookies and auth headers are removed before reports leave the server.

## 9. Uptime alerts (UptimeRobot)

You already have a monitor on `/`. Add a better one:

1. UptimeRobot → **Add New Monitor** → type **HTTP(s)**, URL `https://sltesting.onrender.com/status.json`, interval 5 minutes.
2. The address answers **503** when the database is down, so it alerts you about real problems, not only a dead website.
3. Optional second monitor: type **Keyword**, same URL, keyword `"ok":true`, alert when the keyword **does not exist**.
4. **My Settings → Alert Contacts**: add your email (and Telegram or a push app if you like) and attach them to the monitors.

## 10. Scheduled cleanup

The workflow `.github/workflows/cleanup.yml` runs every day at 04:15 UTC. After adding `SITE_URL`, `CRON_SECRET` (GitHub) and `CRON_SECRET` (Render): **Actions → cleanup → Run workflow** once to test. The log shows the JSON with how many rows were deleted.

## 11. Backups

See [BACKUP_AND_RESTORE.md](BACKUP_AND_RESTORE.md). Short version: add `BACKUP_DATABASE_URL` and `BACKUP_PASSPHRASE`, run **Actions → backup → Run workflow**, then practise one restore.

## 12. Admin access

Set `ADMIN_USERNAMES=yourusername` in Render. Sign in normally, then **Dashboard → Admin** and enter a fresh authenticator code. In the admin area, click a username for that person's sign-in history and security events, and use **Download CSV** to export the audit log.

## 13. Installing the app on a phone

Open the site in Chrome (Android) → menu → **Install app** / **Add to Home screen**. On iPhone: Safari → Share → **Add to Home Screen**. Pages that show your account are never saved offline; only the styles and an "offline" page are.

## 14. Check everything

- [ ] `/status` shows all green and `/status.json` answers `"ok": true`
- [ ] Register page shows the Turnstile box (if enabled)
- [ ] Login page shows the GitHub / Microsoft buttons (if enabled)
- [ ] Changing your email asks for your passkey first (after 5 minutes of inactivity)
- [ ] A new code email looks branded
- [ ] `/privacy` and `/terms` open from the page footer
- [ ] Actions → tests, codeql, cleanup and backup all succeed