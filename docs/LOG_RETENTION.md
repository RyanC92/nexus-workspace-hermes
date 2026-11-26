# Audit and log retention (90 days)

Policy: keep NEXUS audit rows and container stdout for **90 days**. Security
telemetry is retained long enough to investigate an incident and is then
deleted. Shorter retention needs a written exception from the security owner;
longer retention increases breach impact and is not enabled by default.

| Data | Store | Retention | Mechanism |
| --- | --- | --- | --- |
| `audit` table (event, user, ip, correlation, detail) | PostgreSQL | 90 days | pg_cron or host cron |
| Container stdout (one JSON object per line) | Docker log driver / log pipeline | 90 days | driver rotation or pipeline policy |
| Backups (`backups` volume) | pg_dump files | `BACKUP_RETENTION_DAYS` (default 7) | backup sidecar |
| Redis counters | Redis | minutes | disposable, no persistence |

The audit table is `audit` (the model is `Audit`); the timestamp column is
`timestamp` (`timestamptz`). Do not use `audit_event` — that name does not
exist.

## pg_cron schedule

pg_cron must be enabled on the PostgreSQL instance:

- `shared_preload_libraries = 'pg_cron'` in `postgresql.conf`;
- `cron.database_name = 'nexus'` (or create the extension in the database
  you intend to schedule against) and restart PostgreSQL;
- the extension must be created by a superuser/role allowed to install it.

```sql
CREATE EXTENSION IF NOT EXISTS pg_cron;

SELECT cron.schedule(
  'nexus-audit-retention',
  '15 3 * * *',                       -- daily, 03:15 server time
  $$DELETE FROM audit WHERE "timestamp" < now() - interval '90 days'$$
);
```

Verify the job and the last runs:

```sql
SELECT jobid, schedule, command, active FROM cron.job;
SELECT jobid, status, start_time, end_time, return_message
  FROM cron.job_run_details
 ORDER BY start_time DESC
 LIMIT 5;
```

Run the deletion once by hand during a maintenance window (adjust the bound;
keep the interval at 90 days unless you are deliberately shortening it):

```sql
DELETE FROM audit WHERE "timestamp" < now() - interval '90 days';
```

After a large delete, `VACUUM (ANALYZE) audit;` (or let autovacuum catch up)
to reclaim space. Deleting rows does not shrink the file on disk by itself.

### pg_cron checklist

- [ ] Extension installed and `cron.database_name` points at `nexus`.
- [ ] Job scheduled daily and `active = true`.
- [ ] `cron.job_run_details` shows a success within the last 24 h.
- [ ] Alert if the job has not succeeded for 48 h.
- [ ] Legal hold / incident retention checked before any manual delete.

## Host cron alternative

If pg_cron is not available (managed PostgreSQL without extension rights, or
you want the export and delete in one audited script), run it from the host.
Pass the password through the environment, never on the command line.

```sh
# /etc/cron.d/nexus-audit-retention (one physical line; cron does not continue lines)
15 3 * * * root cd /srv/nexus && /usr/bin/env PGPASSWORD="$(grep '^POSTGRES_PASSWORD=' .env | cut -d= -f2-)" docker compose exec -T -e PGPASSWORD db psql -U nexus -d nexus -v ON_ERROR_STOP=1 -c 'DELETE FROM audit WHERE "timestamp" < now() - interval $90 days$;' >>/var/log/nexus-retention.log 2>&1
```

The `$` is SQL dollar-quoting for `90 days`; it stays literal because the
whole `-c` argument is single-quoted, and it avoids nesting single quotes.
Safer variant: export the rows you are about to delete to the log volume first,
or copy them off-host, then delete in the same transaction window. The example
above reads `.env`; protect that file (mode 600) and the log.

## Container stdout

Docker's default `json-file` driver grows without bound. Bound it on the host
or per service, and ship it to the log pipeline for the 90-day copy:

```json
{
  "log-driver": "json-file",
  "log-opts": { "max-size": "10m", "max-file": "5" }
}
```

`max-size`/`max-file` is rotation, not retention: configure the pipeline
(Loki/CloudWatch/your SIEM) to keep 90 days and to alert on ingestion gaps. The
application writes one JSON object per line to stdout and one row to `audit`;
neither path should contain credentials.

## Security notes

- Audit rows contain user ids, source IPs and correlation ids — treat them as
  personal/security data.
- Do not grant the retention job broad rights; it needs only `DELETE` on
  `audit`.
- Never delete audit rows during an open incident or legal hold; document the
  exception.
- Backups contain audit data too; their retention and encryption are in
  `docs/BACKUP.md`.
