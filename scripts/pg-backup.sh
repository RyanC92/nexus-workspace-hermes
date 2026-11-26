#!/bin/sh
# Write a compressed logical backup of the NEXUS PostgreSQL database.
#
# Environment (all supplied by compose or the operator):
#   PGHOST, PGUSER, PGDATABASE, PGPASSWORD
#   BACKUP_DIR (default /backups)
#   BACKUP_RETENTION_DAYS (default 7)
#
# The dump is written to a partial file and renamed only after gzip succeeds,
# so a failed pg_dump can never be mistaken for a restorable backup.
set -eu

: "${PGHOST:=db}"
: "${PGUSER:=nexus}"
: "${PGDATABASE:=nexus}"
: "${PGPASSWORD:?PGPASSWORD is required}"
: "${BACKUP_DIR:=/backups}"
: "${BACKUP_RETENTION_DAYS:=7}"

case "$BACKUP_RETENTION_DAYS" in
    ''|*[!0-9]*) echo "pg-backup: BACKUP_RETENTION_DAYS must be a positive integer" >&2; exit 2 ;;
esac
if [ "$BACKUP_RETENTION_DAYS" -lt 1 ]; then
    echo "pg-backup: BACKUP_RETENTION_DAYS must be at least 1" >&2
    exit 2
fi

umask 077
mkdir -p "$BACKUP_DIR"
stamp=$(date -u +%Y%m%dT%H%M%SZ)
partial="$BACKUP_DIR/.nexus-$stamp.sql.partial"
final="$BACKUP_DIR/nexus-$stamp.sql.gz"

cleanup() {
    rm -f "$partial" "$partial.gz"
}
trap cleanup EXIT HUP INT TERM

pg_dump --no-owner --no-privileges --clean --if-exists --format=plain \
    --file="$partial"
gzip -9 "$partial"
mv "$partial.gz" "$final"
sha256sum "$final" > "$final.sha256"
trap - EXIT HUP INT TERM

find "$BACKUP_DIR" -type f \
    \( -name 'nexus-*.sql.gz' -o -name 'nexus-*.sql.gz.sha256' \) \
    -mtime +"$BACKUP_RETENTION_DAYS" -delete

echo "pg-backup: wrote $final"
