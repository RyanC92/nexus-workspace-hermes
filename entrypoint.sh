#!/bin/sh
# NEXUS container entrypoint.
#
# Alembic owns the schema. Apply pending migrations before gunicorn starts so
# the app never serves on a stale schema; a failed migration aborts the
# container instead of degrading in place. The database must already be
# reachable (compose depends_on: db healthy).
set -eu
flask db upgrade head
exec "$@"
