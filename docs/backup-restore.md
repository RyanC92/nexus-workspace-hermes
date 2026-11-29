# PostgreSQL backup and disaster recovery

NEXUS keeps its whole state in PostgreSQL. Losing the database means losing
accounts, TOTP envelopes, device inventory, groups and audit history. This
runbook covers the automated dump, verification, restore drills and full
disaster recovery.

**Recovery targets (this revision):** RPO ≤ 24 hours (one daily dump; no WAL
archiving), RTO ≈ 30 minutes on a prepared host. Shorten the interval or add
WAL archiving if the deployment needs tighter targets.

## What runs

`compose.yaml` starts a `backup` service next to `db`:

- Same `postgres:17-alpine` image as the server, so `pg_dump`/restore format
  and client/server versions cannot drift.
- Immediately after `db` is healthy, then every `BACKUP_INTERVAL_SECONDS`
  (default 86400), it runs
  `pg_dump --format=custom --no-owner --no-privileges` to
  `/backups/nexus-<UTC timestamp>.dump`.
- Dumps older than `BACKUP_RETENTION_DAYS` (default 14) are deleted.
- Each cycle logs `[backup] wrote /backups/nexus-<timestamp>.dump (<n> bytes)`
  to stdout. A failed `pg_dump` removes the temp file, logs
  `[backup] FAILED: pg_dump exited <n>; no dump written` to stderr, and exits;
  `restart: unless-stopped` retries. A successful dump is renamed into place
  atomically, so a partial file never appears as `nexus-*.dump`.
- `/backups` is the named volume `pg_backups`; files are written with
  `umask 077` by uid 70 (postgres).
- The service attaches only to the internal `backend` network and has a
  read-only root filesystem. It starts as root only to `chown` the volume,
  then drops to `postgres` with `gosu`. Capabilities are dropped to `ALL` and
  only `CHOWN` (volume ownership) plus `SETUID`/`SETGID` (the gosu drop) are
  added back.

The volume contains every account hash, encrypted TOTP seed, audit row and
device address. Treat it as production data: encrypt off-host copies, restrict
host access, and never commit or paste a dump.

## Daily checks

```bash
# Is the runner alive and did the last cycle log a dump?
docker compose ps backup
docker compose logs --tail=20 backup   # expect a '[backup] wrote …' line
docker compose logs --tail=20 backup 2>&1 | grep -q '\[backup\] FAILED' \
  && echo BACKUP_FAILED || true

# Newest dump and its age (fails if there is no dump in the last 26 hours)
docker compose exec -T backup sh -c \
  'find /backups -maxdepth 1 -name "nexus-*.dump" -mmin -1560 | grep -q .' \
  && echo BACKUP_FRESH || echo BACKUP_STALE

# Readable archive: lists the TOC without touching the live database
docker compose exec -T backup sh -c \
  'pg_restore --list "$(ls -1t /backups/nexus-*.dump | head -1)" | head'
```

Alert on `BACKUP_STALE`, on a non-zero `pg_restore --list` exit, or on a
restart loop in `docker compose ps`. A failed `pg_dump` exits the loop and the
container restarts (`restart: unless-stopped`), which retries against the same
database; fix the cause (disk full, credentials, database down) rather than
letting retries mask it.

Retention counts days, not bytes. If the database is large, add a size cap or
move older dumps off the volume; a full volume makes `pg_dump` fail.

## Restore drill (do this monthly)

Restore into a scratch database on the same server. This proves the archive is
usable without touching production.

```bash
# 1. Create the scratch database (owner is the existing nexus role)
docker compose exec -T db createdb -U nexus -T template0 nexus_restore_drill

# 2. Restore the newest dump from inside the backup container, which sees both
#    /backups and the db host. PGPASSWORD comes from the service environment;
#    never put the password on the command line.
docker compose exec -T backup sh -c '
  set -eu
  dump=$(ls -1t /backups/nexus-*.dump | head -1)
  pg_restore --host=db --username=nexus --dbname=nexus_restore_drill \
    --no-owner --no-privileges "$dump"
'

# 3. Verify the schema revision and the important tables
docker compose exec -T backup psql --host=db --username=nexus \
  --dbname=nexus_restore_drill -c 'select version_num from alembic_version;'
docker compose exec -T backup psql --host=db --username=nexus \
  --dbname=nexus_restore_drill -c '\dt'
docker compose exec -T backup psql --host=db --username=nexus \
  --dbname=nexus_restore_drill -c \
  'select count(*) as users from "user"; select count(*) as devices from device; select count(*) as audit_rows from audit;'

# 4. Prove a TOTP envelope decrypts with the current KEK (read-only check).
#    This is the step that catches a KEK mismatch before a real recovery.
docker compose exec -T nexus python - <<'PY'
from app.main import app, User, db, user_seed
with app.app_context():
    row = db.session.query(User).filter(User.totp_envelope.isnot(None)).first()
    if row is None:
        print('no TOTP envelope to check')
    else:
        secret = user_seed(row)
        print('envelope decrypts for user', row.id, 'seed length', len(secret or ''))
PY

# 5. Drop the scratch database
docker compose exec -T db dropdb -U nexus nexus_restore_drill
```

Record the drill date, dump timestamp, row counts and envelope result. A drill
that only checks `pg_restore` exit 0 is not enough: the envelope check proves
the KEK supplied to the new deployment is the one that encrypted the seeds.

## Full disaster recovery (new host)

Preconditions: the release checkout, the off-host dump, and the secret material
(`NEXUS_SECRET_KEY`, `NEXUS_TOTP_KEK`, `POSTGRES_PASSWORD`, OIDC/OIDC-adjacent
configuration) are available. **Without the KEK that was active when the dump
was taken, TOTP enrollments cannot be decrypted**; users need admin recovery.
Keep the KEK in a separate secret store from the backup archive.

1. Install Docker/Compose, check out the release, restore `.env` with mode 0600.
2. Start only the database: `docker compose up -d db`, then wait until
   `docker compose ps db` reports healthy.
3. Load the dump. Choose one:
   - Copy it into the `pg_backups` volume and run `pg_restore` from the backup
     container as in the drill, or
   - bind-mount the file into a one-off backup container:
     ```bash
     docker compose run --rm --no-deps \
       -v "$PWD/nexus-RESTORE.dump:/restore.dump:ro" \
       --entrypoint sh backup -c \
       'pg_restore --host=db --username=nexus --dbname=nexus --no-owner --no-privileges /restore.dump'
     ```
4. Start the app: `docker compose up -d nexus backup`. The entrypoint runs
   `flask db upgrade head`; a dump from an older release is advanced, a dump
   from a newer release is refused. Never restore a newer schema into an older
   image.
5. Verify: `docker compose ps` (nexus healthy), `GET /healthz`, sign in with an
   enrolled account, list devices/groups, read `GET /api/audit` as an auditor or
   admin, and confirm the backup runner created a fresh dump.
6. Rotate `POSTGRES_PASSWORD` if the old one may have been exposed during the
   recovery, and revoke sessions for accounts you do not trust.

## Restore safety rules

- Restore into a scratch database first whenever the production database is
  still reachable. Never run `pg_restore --clean` against production without a
  fresh volume snapshot.
- Stop `nexus` before replacing the production database so no worker writes
  during the restore; leave `db` running.
- The dump is a point-in-time copy: writes after it are lost. Note the dump
  timestamp in the incident record.
- Keep dumps encrypted off-host (`age`, `gpg` or an encrypted bucket) and keep
  the encryption key out of the same bucket. The KEK and the dump must not be
  stored together.
- A `postgres_data` volume snapshot is a faster recovery path for host-level
  incidents, but it is not portable across PostgreSQL majors and it lives on the
  same host. Use logical dumps as the portable, verifiable path.

## Failure modes

| Symptom | Likely cause | Action |
| --- | --- | --- |
| No new dump, log shows auth error | `POSTGRES_PASSWORD` changed without recreating `backup` | Update `.env`, `docker compose up -d --force-recreate backup`. |
| `pg_dump` exits non-zero, container restarts | Database down, disk full, permission on `/backups` | Check `docker compose logs backup`, `df -h`, volume ownership. |
| `pg_restore` fails on an ACL/owner | Restoring with `--no-owner --no-privileges` omitted or a different role | Re-run with both flags as the `nexus` role. |
| Envelope check fails after restore | Wrong `NEXUS_TOTP_KEK` | Supply the KEK that was active at dump time; rewrap or admin-recover. |
| `alembic_version` newer than the image | Dump came from a newer release | Deploy that release instead of downgrading. |
| `BACKUP_STALE` but logs look fine | Interval raised or clock skew | Check `BACKUP_INTERVAL_SECONDS`, container clock, volume mount. |
