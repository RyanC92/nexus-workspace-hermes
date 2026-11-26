#!/bin/sh
# Apply database migrations once before the app server starts.
# Set NEXUS_DB_STAMP_BASELINE=1 only for a database created by the old
# create_all() scaffold; it marks the baseline as already applied.
set -eu

if [ "${NEXUS_DB_STAMP_BASELINE:-0}" = "1" ]; then
    echo "Stamping baseline migration (existing create_all schema)"
    flask db stamp 0001_baseline
fi

if [ "${NEXUS_RUN_MIGRATIONS:-1}" = "1" ]; then
    flask db upgrade
fi

exec "$@"
