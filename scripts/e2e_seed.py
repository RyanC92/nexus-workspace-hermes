#!/usr/bin/env python3
"""Seed fixtures for the Playwright smoke suite.

Run inside the NEXUS container after the smoke user exists:

    docker compose exec -T -e TEST_USER_EMAIL -e TEST_TOTP_SECRET \
        nexus python - < scripts/e2e_seed.py

The command is idempotent. It enables TOTP for the already-created user with
the known TEST_TOTP_SECRET and adds two documentation-only devices so the
workspace has real inventory to render. Addresses are RFC 5737 ranges; no real
infrastructure is touched.
"""
import os
import sys

import pyotp

from app.main import Device, User, app, db, encrypt_secret, totp_fernet

SSH_DEVICE = {'name': 'e2e-ssh', 'protocol': 'ssh', 'host': '192.0.2.10'}
RDP_DEVICE = {'name': 'e2e-rdp', 'protocol': 'rdp', 'host': '192.0.2.20'}


def required(name):
    value = (os.environ.get(name) or '').strip()
    if not value:
        sys.exit(f'{name} is required to seed the Playwright smoke fixtures')
    return value


def main():
    email = required('TEST_USER_EMAIL').lower()
    secret = required('TEST_TOTP_SECRET').upper()
    try:
        pyotp.TOTP(secret).now()
    except Exception as error:  # any invalid seed must stop CI
        sys.exit(f'TEST_TOTP_SECRET is not a pyotp-compatible base32 secret: {error}')

    with app.app_context():
        user = db.session.query(User).filter_by(email=email).first()
        if not user:
            sys.exit(f'no user {email}; run `flask create-user` first')

        user.totp_secret = encrypt_secret(totp_fernet, secret)
        user.totp_enabled = True

        for spec in (SSH_DEVICE, RDP_DEVICE):
            device = db.session.query(Device).filter_by(
                owner_id=user.id,
                protocol=spec['protocol'],
                host=spec['host'],
            ).first()
            if device is None:
                db.session.add(Device(owner_id=user.id, **spec))
            else:
                device.name = spec['name']

        db.session.commit()
        print(f'Seeded TOTP and device inventory for {email}')


if __name__ == '__main__':
    main()
