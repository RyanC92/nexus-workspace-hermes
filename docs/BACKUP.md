# Backup and restore

## Scope

| Data | Backup? | Method |
| --- | --- | --- |
| PostgreSQL (`nexus`) | yes | `pg_dump` logical dump, gzip, SHA-256 |
| Redis | no | rate-limit counters only; no persistence configured |
| Guacamole database | separately | its own stack and volume; follow Guacamole docs |
| `.env`, TLS keys | operator | secret manager or encrypted backup, never plaintext |

The backup sidecar runs `pg_dump` against the live database. It does not need
filesystem access to the database volume and does not publish a port.

## Enable the sidecar

    # one dump now, then exit
    docker compose --profile backup run --rm -e BACKUP_ONCE=1 backup

    # daily loop (default interval 86400 s, retention 7 days)
    docker compose --profile backup up -d backup

    # inspect without printing data
    docker compose exec backup ls -lh /backups
    docker compose exec backup sha256sum -c /backups/nexus-<stamp>.sql.gz.sha256

Files land in the `backups` named volume as:

    nexus-YYYYMMDDTHHMMSSZ.sql.gz
    nexus-YYYYMMDDTHHMMSSZ.sql.gz.sha256

The script writes to a hidden `.partial` file and renames only after gzip
succeeds, so an interrupted dump is never mistaken for a restore point.
Retention deletes `nexus-*.sql.gz` and their checksums older than
`BACKUP_RETENTION_DAYS`.

## Host cron alternative

If you prefer the host scheduler (for example to copy dumps off-box):

    # /etc/cron.d/nexus-backup
    15 2 * * * root cd /srv/nexus && docker compose --profile backup run --rm -e BACKUP_ONCE=1 backup >>/var/log/nexus-backup.log 2>&1

Ship the volume contents off-host with restic, borg, rclone or your platform's
snapshot service. Encrypt backups at rest and in transit; a dump contains
password hashes, encrypted TOTP seeds, recovery-code hashes and audit rows.

## Restore drill (do this before you need it)

Never practise on the live database. Use a scratch database on the same
PostgreSQL instance, or a disposable compose project.

1. Pick a dump and verify it:

       docker compose --profile backup run --rm --entrypoint sh backup \
         -c 'sha256sum -c /backups/nexus-<stamp>.sql.gz.sha256'

2. Start only the database:

       docker compose up -d db

3. Create a scratch database:

       docker compose exec -T db psql -U nexus -d postgres \
         -c 'CREATE DATABASE nexus_restore;'

4. Restore into it. The dump uses `--clean --if-exists`, so it is safe to
   replay into an existing scratch database:

       docker compose --profile backup run --rm --entrypoint sh backup \
         -c 'gunzip -c /backups/nexus-<stamp>.sql.gz' \
         | docker compose exec -T db psql -U nexus -d nexus_restore -v ON_ERROR_STOP=1

5. Verify:

       docker compose exec -T db psql -U nexus -d nexus_restore -c \
         "SELECT (SELECT count(*) FROM \"user\") AS users,
                 (SELECT count(*) FROM audit_event) AS audit_rows;"
       docker compose exec -T db psql -U nexus -d nexus_restore -c \
         "SELECT version_num FROM alembic_version;"

   Compare `alembic_version` with `migrations/versions/` in the deployed
   revision. A dump from a newer schema must not be restored into older code.

6. Optional application smoke test: point a disposable nexus at
   `DATABASE_URL=.../nexus_restore`, start it with `NEXUS_RUN_MIGRATIONS=0`,
   and confirm `/healthz` and a login. Do not attach the real host port.

7. Drop the scratch database:

       docker compose exec -T db psql -U nexus -d postgres \
         -c 'DROP DATABASE nexus_restore;'

### Full disaster recovery

1. Stop application writes: `docker compose --profile backup stop nexus backup`.
2. Recreate the database. Either restore into the existing `nexus` database
   with `--clean --if-exists`, or, for a clean volume, remove only the data
   volume after confirming the dump is verified:
   `docker compose down` then `docker volume rm <project>_postgres_data`.
3. Start `db` and wait for healthy.
4. Restore from the backup volume (adjust the dump name):

       docker compose --profile backup run --rm --entrypoint sh backup \
         -c 'gunzip -c /backups/nexus-<stamp>.sql.gz' \
         | docker compose exec -T db psql -U nexus -d nexus -v ON_ERROR_STOP=1
5. Start nexus with `NEXUS_RUN_MIGRATIONS=0` if the dump already matches the
   deployed schema, otherwise let the entrypoint upgrade.
6. Verify `/healthz`, login, MFA, an audit row and a device list.
7. Restart the backup sidecar and take a fresh dump.

Record the restore date, dump name, duration and verification result. A
quarterly drill is a reasonable default; increase frequency before releases.

## Volume snapshots

Snapshots are a complement, not a replacement, for logical dumps.

- PostgreSQL is not crash-consistent across arbitrary file snapshots. Quiesce
  writes (`docker compose stop nexus` or `pg_backup_start`/`pg_backup_stop`)
  or accept that the snapshot is crash-consistent at best. A snapshot of a
  running database can require WAL replay and may not open cleanly.
- LVM/ZFS/btrfs/EBS snapshots capture the whole volume, including WAL, so they
  can be faster to restore than a dump. Test mounting and starting PostgreSQL
  from a snapshot before relying on it.
- Snapshot the `backups` volume too, or copy dumps off-host, so a host loss
  does not take the only copy.
- Keep at least one copy off the host and one immutable/versioned copy. Ransomware
  and credential theft target reachable backups first.
- For point-in-time recovery, enable WAL archiving and `pg_basebackup`; plain
  volume snapshots do not provide PITR.

## Security

- Dumps contain authenticators and audit data. Restrict the `backups` volume
  to the Docker root user, encrypt off-host copies and limit restore access.
- The backup container runs with a read-only root filesystem, `cap_drop: ALL`
  and `no-new-privileges`, and joins only `nexus_backend`.
- `PGPASSWORD` is passed through the environment, never on the `pg_dump`
  command line or in a URL logged by the script.
- Do not restore an untrusted dump into production; it can contain unsafe
  objects and ownership directives. The script uses `--no-owner
  --no-privileges` for portability and reduced blast radius.
