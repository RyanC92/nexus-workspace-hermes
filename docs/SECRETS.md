# Secret handling and rotation

NEXUS reads secrets only from the process environment. Compose loads them from
a local `.env`; the application never reads a secret file and never writes a
secret to logs, the database or an API response.

## Local and server setup

    install -m 600 .env.example .env
    # edit .env: replace every REPLACE_WITH_* value
    scripts/check-secrets.sh .env

- `.env` is ignored by git (`.gitignore` contains `.env` and `.env.*`, with
  `.env.example` explicitly re-included). Never commit a real value.
- Keep the file mode `0600`. The checker warns when group/other bits are set.
- Do not pass secrets as command-line arguments; they appear in `ps` and shell
  history. Do not bake them into images or compose files.
- On a server, use the platform secret store (systemd credentials, Docker
  secrets, cloud secret manager) to render `.env` at deploy time, or inject the
  variables directly into the service environment. Keep the rendered file out
  of backups that are not encrypted.
- Docker environment variables are visible to anyone with access to the Docker
  API or container inspection. Treat the Docker socket as root-equivalent.

## Required secrets

| Variable | Minimum | Format | Used by |
| --- | --- | --- | --- |
| `NEXUS_SECRET_KEY` | 32 chars | random URL-safe text | Flask session signing; placeholders rejected |
| `NEXUS_TOTP_KEY` | one valid key | Fernet key (44 chars, decodes to 32 bytes) | TOTP seed envelope encryption |
| `POSTGRES_PASSWORD` | 24 chars | A-Z a-z 0-9 `-` `_` only | PostgreSQL and `DATABASE_URL` |
| `REDIS_PASSWORD` | 24 chars | A-Z a-z 0-9 `-` `_` only | Redis `requirepass` and limiter URI |

Generate values:

    python -c "import secrets; print(secrets.token_urlsafe(48))"          # NEXUS_SECRET_KEY
    python -c "import secrets; print(secrets.token_urlsafe(32))"          # POSTGRES_PASSWORD
    python -c "import secrets; print(secrets.token_urlsafe(32))"          # REDIS_PASSWORD
    python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"  # NEXUS_TOTP_KEY

`token_urlsafe` output is URL-safe, which matters because the database and
Redis passwords are embedded in connection URIs without escaping.

## Startup enforcement

With `NEXUS_ENV=production`, `app/secret_checks.py` runs before the Flask app
exists and aborts startup when:

- `NEXUS_SECRET_KEY` is missing, shorter than 32 characters, or a placeholder;
- `NEXUS_TOTP_KEY` is missing, malformed, or a placeholder;
- `DATABASE_URL` is missing, SQLite, lacks a password, or has a password
  shorter than 24 characters;
- `RATELIMIT_STORAGE_URI`/`REDIS_URL` is missing, `memory://`, not Redis, or
  lacks a password shorter than 24 characters;
- `POSTGRES_PASSWORD` or `REDIS_PASSWORD` is set but weak or not URL-safe.

Error messages name the variable and the rule, never the value. A missing or
weak secret fails closed instead of falling back to a development default.

## CI and review gate

`scripts/check-secrets.sh [.env]` applies the same policy plus the requirement
that `POSTGRES_PASSWORD` and `REDIS_PASSWORD` are present. In file mode it
does not require `DATABASE_URL` or `RATELIMIT_STORAGE_URI` because compose
builds those from the named passwords; when they are present they are still
validated. It parses `KEY=VALUE` lines without sourcing the file, prints only
`OK` or a variable name, and never echoes a value. CI runs it with throwaway
values and the URLs supplied directly.

Run before every deploy:

    scripts/check-secrets.sh .env
    docker compose config --quiet

## Rotation

### NEXUS_TOTP_KEY

1. Generate a new Fernet key.
2. Set `NEXUS_TOTP_KEY=<new>,<old>`. New encryptions use the first key;
   decryption tries every key.
3. Restart nexus. Confirm TOTP login works for an enrolled account.
4. Re-encrypt or re-enroll remaining seeds, then remove the old key.

### POSTGRES_PASSWORD

1. `docker compose exec db psql -U nexus -d nexus -c "ALTER USER nexus WITH PASSWORD 'NEW';"`
2. Update `POSTGRES_PASSWORD` in `.env` (and `DATABASE_URL` is built from it).
3. `docker compose up -d --force-recreate db nexus`.
4. Verify login and `/healthz`. Roll back with the old value if needed.

### REDIS_PASSWORD

Redis is stateless; rotating the password logs out no durable data. Update
`.env`, then `docker compose up -d --force-recreate redis nexus`. Old and new
passwords cannot both be valid, so rotate redis and nexus together.

### NEXUS_SECRET_KEY

Rotating the Flask secret invalidates every session and pending CSRF token;
users must sign in again. Coordinate a maintenance window, update `.env`, and
recreate nexus. TOTP seeds are encrypted with `NEXUS_TOTP_KEY`, not this value,
so they are unaffected.

## Incident response

- If a secret is committed, rotate it immediately; removing the commit is not
  enough. Purge it from CI logs and image layers as well.
- If `.env` is exposed, also check Docker inspect access, shell history,
  backups and process listings.
- The audit log redacts password/secret/totp/otp/token shapes, but do not rely
  on redaction as a substitute for never passing secrets to log calls.
