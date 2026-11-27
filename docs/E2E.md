# E2E smoke tests (Playwright, Chromium)

The smoke suite proves the browser path works end to end against a real NEXUS
stack: the password + TOTP login, the live workspace inventory, session tabs
and the honest "gateway not configured" error. It is Chromium-only and does
not require a real RDP/VNC target.

## What runs

| Spec | Contract |
| --- | --- |
| `tests/e2e/auth-smoke.spec.ts` | Real `/login` -> `/mfa` -> `/` flow with the seeded TOTP secret. Asserts the live-data banner, metrics derived from `/api/devices`, the seeded device cards, and no synthetic fleet/shell payloads. |
| `tests/e2e/dashboard-smoke.spec.ts` | Reuses the `storageState` written by `tests/e2e/global-setup.ts`. Checks `/api/devices` renders, an authorized SSH session shows a session tab with a close control, and an RDP launch against an unconfigured Guacamole gateway shows the 503 `GUAC_API_URL` guidance instead of a fake desktop. |

`global-setup.ts` signs in once and stores the server-side session in
`storageState.json`. The auth spec clears storage state, so it still exercises
the complete login flow.

## Prerequisites

- Node.js 20 or newer.
- Chromium for Playwright: `npx playwright install --with-deps chromium`.
- A running NEXUS stack the browser can reach. Compose is the documented path
  below; any deployment with the same environment works if `BASE_URL` points
  at it.
- Node dependencies: `npm ci`.

## Environment variables

| Variable | Purpose |
| --- | --- |
| `BASE_URL` | Stack origin. Default `http://127.0.0.1:8080`. No trailing slash needed. |
| `TEST_USER_EMAIL` | Email of the smoke user created with `flask create-user`. |
| `TEST_USER_PASSWORD` | Password for that user (at least 12 characters, enforced by the CLI). |
| `TEST_TOTP_SECRET` | Base32 TOTP seed, pyotp-compatible. The seed script encrypts it into the user row. |

These are disposable CI fixtures, never production credentials. Keep them out
of `.env` files that are committed.

## Start a local stack

Use the repository compose file with loopback HTTP development settings. The
values below are CI-only fixtures; generate real secrets for anything shared.

```bash
export NEXUS_ENV=development
export NEXUS_SECURE_COOKIES=0
export NEXUS_SECRET_KEY=3f514e024fe27fe95b40946e3cda470ba5f916eb35d87140658b10237a474fdf
export NEXUS_TOTP_KEY=dhF4s-708CUD3US2Hs8aN2VSJzDkRJQOF6Epx9GLkNc=
export POSTGRES_PASSWORD=MxdbF1y8VuFuPmEQyBh_3h2grHT6xQXTYYs6c4SsgRs
export REDIS_PASSWORD=5DnsW6x2kt-mC7lpvYjLQNGxHtxwREWb9lHi4eaRuO0

docker compose up -d --build
```

Wait until `http://127.0.0.1:8080/readyz` returns 200, then create the user.
`flask create-user` prompts for email, role and password, so feed it three
lines (CI does exactly this):

```bash
export TEST_USER_EMAIL=e2e-owner@example.test
export TEST_USER_PASSWORD='e2e-owner-password-2f8c1d'
export TEST_TOTP_SECRET=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP

printf '%s\n%s\n%s\n' "$TEST_USER_EMAIL" operator "$TEST_USER_PASSWORD" \
  | docker compose exec -T nexus flask create-user
```

## Seed TOTP and device inventory

```bash
docker compose exec -T \
  -e TEST_USER_EMAIL="$TEST_USER_EMAIL" \
  -e TEST_TOTP_SECRET="$TEST_TOTP_SECRET" \
  nexus python - < scripts/e2e_seed.py
```

The script is idempotent. It:

- encrypts `TEST_TOTP_SECRET` with the stack's `NEXUS_TOTP_KEY` and sets
  `totp_enabled`, so sign-in goes straight to the code prompt (no enrollment
  or recovery-code screen), and
- adds two devices owned by the smoke user: `e2e-ssh` (192.0.2.10) and
  `e2e-rdp` (192.0.2.20), both RFC 5737 documentation addresses.

It never changes application code, and it must run with the same
`DATABASE_URL` and key material as the NEXUS server.

## Run the suite

```bash
npm ci
npx playwright test --list              # discover the Chromium specs
npx playwright test                     # full smoke run
npx playwright test tests/e2e/auth-smoke.spec.ts
npx playwright show-report              # after a run
```

Pass the same `TEST_*` variables and, if the stack is not on 8080:

```bash
BASE_URL=http://127.0.0.1:18080 TEST_USER_EMAIL=... TEST_USER_PASSWORD=... \
  TEST_TOTP_SECRET=... npx playwright test
```

On CI, retries are 1, workers are 1, screenshots are captured on failure and
HTML/trace artifacts are uploaded. Locally the run uses the list reporter and
retries are 0.

## Tear down

```bash
docker compose down -v
```

## CI

`.github/workflows/ci.yml` has an independent, blocking `e2e` job:

1. installs Node and `npm ci`,
2. restores the Playwright browser cache and installs Chromium,
3. starts the compose stack with the fixture secrets in development mode,
4. waits for `/readyz`, creates the user with `flask create-user`, seeds TOTP
   and devices,
5. runs `npx playwright test`, then uploads the report on failure and always
   stops the stack.

Only Chromium is installed. There is no real Guacamole gateway, so the 503
assertion is expected and is part of the contract.
