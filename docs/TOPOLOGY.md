# NEXUS deployment topology

## Processes and networks

    internet
       |  HTTPS
    reverse proxy (optional, operator-managed)
       |  127.0.0.1:8080
    +---------------- internal bridge ----------------+
    |  nexus (gunicorn, uid 10001)                    |
    |    |-- PostgreSQL  db:5432 (no host port)       |
    |    |-- Redis       redis:6379 (no host port)    |
    +-------------------------------------------------+

- Only nexus publishes a port, bound to 127.0.0.1 by default.
- db and redis are reachable only on the internal bridge.
- Guacamole/guacd is an independent stack (guacamole/compose.yaml). NEXUS does
  not create gateway sessions and never stores RDP passwords.

## Environment contract

| Variable | Default | Effect |
| --- | --- | --- |
| NEXUS_ENV | development | production enables strict startup checks |
| NEXUS_SECRET_KEY | random (dev only) | required in production |
| NEXUS_SECURE_COOKIES | 1 | must be 1 in production; startup fails otherwise |
| NEXUS_SESSION_ABSOLUTE_TIMEOUT | 43200 | absolute session age in seconds |
| RATELIMIT_STORAGE_URI | redis://redis:6379/0 | shared limiter; memory:// rejected in production |
| TRUSTED_PROXIES | 0 | number of proxy hops whose X-Forwarded-* headers are trusted |
| NEXUS_ALLOWED_HOSTS | empty | optional comma-separated exact names or CIDRs for device targets |
| DATABASE_URL | sqlite dev file | PostgreSQL URL in compose |

## Reverse proxy and client IPs

With TRUSTED_PROXIES=0 (default), Flask ignores X-Forwarded-For, X-Forwarded-
Proto, X-Forwarded-Host, X-Forwarded-Port and X-Forwarded-Prefix. A direct
client therefore cannot spoof its address or scheme to evade per-IP rate
limits or secure-cookie decisions.

If exactly one reverse proxy fronts NEXUS, set TRUSTED_PROXIES=1. The proxy
must overwrite (not append to) forwarded headers it accepts from clients, and
the app must not be reachable directly. Each additional proxy hop increases the
count. Setting the count too high lets a client prepend a forged address.

Example (Caddy or nginx on the same host):

    TRUSTED_PROXIES=1
    RATELIMIT_STORAGE_URI=redis://redis:6379/0

## Rate limiting

- Flask-Limiter uses redis://redis:6379/0, so counters are shared across
  gunicorn workers and replicas. Redis has no persistence and no host port;
  it is a disposable abuse-control store, not an audit store.
- Defaults: 120/minute per client; login 8/minute; MFA 10/minute; OIDC start/
  callback 10/minute; invite acceptance 10/minute.
- In production, configuring memory:// aborts startup instead of silently
  running per-process counters.

## Sessions

- Signed Flask session cookie (HttpOnly, SameSite=Lax, Secure in production).
- Login age is stored server-side in the signed session and checked on every
  authenticated request alongside session_version. Default absolute lifetime
  is 12 hours; lower it for higher-assurance deployments.

## Device target validation (SSRF)

- Device create/update calls validate_device_host() before persisting.
- Blocked always: cloud metadata hostnames, 169.254.0.0/16, fe80::/10,
  0.0.0.0 and ::.
- Blocked in production: 127.0.0.0/8 and ::1 (loopback is a dev convenience).
- Fail closed: names that do not resolve are rejected.
- NEXUS_ALLOWED_HOSTS, when set, requires every target to match an exact name
  or fall inside a CIDR. It cannot re-enable link-local/metadata ranges.
  Example: NEXUS_ALLOWED_HOSTS=10.10.0.0/16,rd-gateway.example
- The future connection broker must re-run validation at connect time and pin
  the resolved IP to prevent DNS rebinding.

## Audit and logging

- One JSON object per line on stdout (and one audit row) for every event:
  timestamp, event, user_id, ip, correlation_id, redacted detail.
- Collection: ship container stdout to the log pipeline; protect it as
  security telemetry. The redactor masks password/secret/totp/otp/token
  key-value shapes but does not replace disciplined call sites.

## Health and startup

- /healthz returns 200 without authentication.
- nexus waits for db and redis healthchecks before starting.
- Production startup fails when NEXUS_SECRET_KEY is missing, secure cookies are
  disabled, or the limiter falls back to memory://.

## Rollback

- This branch is not deployed. To roll back locally: git switch main, remove the
  redis service and the new environment keys from compose.yaml, drop the redis
  pin from requirements.in and regenerate requirements.lock, then restart the
  stack. Database schema is unchanged by this task.
