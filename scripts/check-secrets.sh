#!/bin/sh
# Validate deployment secrets without printing their values.
#
# Usage:
#   scripts/check-secrets.sh [.env]
#
# With no argument, values are read from the process environment (CI). With a
# file, KEY=VALUE lines are parsed without sourcing or executing the file.
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(dirname "$SCRIPT_DIR")

exec python3 - "$ROOT" "${1:-}" <<'PY'
import os
import sys

root, env_file = sys.argv[1], sys.argv[2]
sys.path.insert(0, root)

from app.secret_checks import SecretPolicyError, validate_secrets  # noqa: E402

# A file is authoritative: do not let ambient CI/shell variables mask a
# missing or weak value in the file. Environment mode reads the process env.
env = {} if env_file else dict(os.environ)
if env_file:
    try:
        mode = os.stat(env_file).st_mode & 0o777
    except OSError as exc:
        print(f"check-secrets: cannot read {env_file}: {exc}", file=sys.stderr)
        raise SystemExit(2)
    if mode & 0o077:
        print(
            f"check-secrets: warning: {env_file} is accessible by group/other "
            f"(mode {oct(mode)}); use chmod 600",
            file=sys.stderr,
        )
    try:
        with open(env_file, encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                if line.startswith("export "):
                    line = line[len("export "):]
                if "=" not in line:
                    continue
                name, value = line.split("=", 1)
                name = name.strip()
                value = value.strip()
                if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
                    value = value[1:-1]
                env[name] = value
    except OSError as exc:
        print(f"check-secrets: cannot read {env_file}: {exc}", file=sys.stderr)
        raise SystemExit(2)

try:
    # A plain .env holds the named passwords; compose builds the URLs. CI
    # supplies the URLs directly, so require them only in that mode.
    validate_secrets(env, require_named_passwords=True, require_urls=not env_file)
except SecretPolicyError as exc:
    print(f"check-secrets: FAIL: {exc}", file=sys.stderr)
    raise SystemExit(1)

print("check-secrets: OK")
PY
