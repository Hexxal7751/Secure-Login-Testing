# Backups and restoring

Supabase's free plan does not give you downloadable backups, so this project makes its own every night
(`.github/workflows/backup.yml`). The dump is **encrypted with your passphrase before it is uploaded**, because
this repository is public. Without the passphrase the file is useless, so **keep the passphrase safe**.

## One-time setup

1. Supabase → **Connect** → copy the **Session pooler** connection string (port 5432, host ends in `pooler.supabase.com`).
   The direct connection does not work from GitHub because it needs IPv6.
2. GitHub → Settings → Secrets and variables → Actions → add:
   - `BACKUP_DATABASE_URL`: that connection string
   - `BACKUP_PASSPHRASE`: a long random passphrase. Save it in your password manager **and** somewhere offline.
3. **Actions → backup → Run workflow**. After a minute there is an artifact called `database-backup`.

Backups run every night at 03:30 UTC and are kept for 14 days. A backup contains your users' data, so never
share the file or the passphrase.

## Restoring (rehearse this once!)

You need Docker, or PostgreSQL 17 client tools, and the encrypted file.

```bash
# 1. download the artifact from the Actions run, unzip it, then decrypt
gpg --batch --pinentry-mode loopback --passphrase 'YOUR PASSPHRASE' -o backup.dump -d backup-2026-11-30.dump.gpg

# 2. restore into an EMPTY database (a new Supabase project or a local one)
docker run --rm -v "$PWD:/b" postgres:17 \
  pg_restore --no-owner --no-privileges --clean --if-exists -d "postgresql://USER:PASSWORD@HOST:5432/postgres" /b/backup.dump

# 3. check the data
psql "postgresql://USER:PASSWORD@HOST:5432/postgres" -c "select count(*) from users;"
```

Then point the app at it: change `SUPABASE_URL` in Render to the restored database. The table
`alembic_version` is part of the backup, so the app knows which migrations are already applied.

After restoring into a **new** Supabase project, run `supabase_rls_policies.sql` in the SQL editor to put the
row-level-security policies back.

## Good habits

- Once a month: restore the newest backup into a throw-away database and run the check query above.
- Rotate `BACKUP_PASSPHRASE` once a year; old backups still need the old passphrase.
- If you only want to keep backups privately, make the repository private or download the artifacts and delete them.