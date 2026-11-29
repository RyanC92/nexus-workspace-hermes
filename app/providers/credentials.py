"""Shared server-side credential-store parsing for remote providers.

Task 7 finding 2: the RDP and VNC providers had forked copies of the store
container checks, the mandatory host pin and the optional address pin. This
module owns that shared half; a provider keeps only its protocol-specific
field rules (RDP username/domain/passwordless, VNC password) and passes the
one flag it needs (whether a migration-only unpinned entry is tolerated).
A third provider uses this helper instead of forking it again.

Nothing here imports Flask or the models. The caller supplies the saved
Device.host and, at use time, the IP literal the gateway actually dials, so
the address pin is always compared with the destination that is connected
to rather than a separate lookup. Error messages never include store values.
"""
from __future__ import annotations

import ipaddress
import json
import os

from .base import ProviderConfigurationError

#: Values accepted by a migration-only unpinned escape hatch.
TRUTHY = frozenset({'1', 'true', 'yes', 'on'})


def normalise_host(value):
    """Compare hostnames case-insensitively, tolerating a trailing root dot."""
    return str(value).strip().lower().rstrip('.')


def load_credential_store(env_name):
    """Parse the JSON store from env_name; unset/empty -> None.

    A parsed JSON null is a malformed store, not an absent one: returning
    None here would be indistinguishable from an unset variable and would
    make the provider dial with no credential. JSON "no store" is expressed
    by unsetting/emptying the variable, never by null.
    """
    raw = os.environ.get(env_name, '').strip()
    if not raw:
        return None
    try:
        store = json.loads(raw)
    except ValueError as exc:
        raise ProviderConfigurationError(
            '%s is not valid JSON' % env_name) from exc
    if store is None:
        raise ProviderConfigurationError(
            '%s must be a JSON object' % env_name)
    return store


def entry_for_device(store, device_id, env_name):
    """Return the raw entry for device_id, or None when the store has none."""
    if not isinstance(store, dict):
        raise ProviderConfigurationError(
            '%s must be a JSON object' % env_name)
    entry = store.get(str(device_id))
    if entry is None:
        return None
    if not isinstance(entry, dict):
        raise ProviderConfigurationError(
            '%s entry for a device must be a JSON object' % env_name)
    return entry


def _verify_host_pin(entry, device_id, env_name, expected_host, *,
                     allow_unpinned_env=None, label='credential', logger=None):
    """Enforce the mandatory host pin, with an optional migration hatch.

    allow_unpinned_env is the flag: RDP passes its legacy escape hatch, VNC
    passes None so an unpinned entry is always refused. A warning is emitted
    through the caller's logger so caplog sees it under that provider name.
    """
    if not isinstance(expected_host, str) or not expected_host.strip():
        # Fail closed rather than skip the pin check: a caller without the
        # device row cannot prove which host this credential belongs to.
        raise ProviderConfigurationError(
            'credential host pin cannot be verified without the device row')

    pin_host = entry.get('host')
    if pin_host is None:
        if (allow_unpinned_env is not None
                and os.environ.get(allow_unpinned_env, '').strip().lower()
                in TRUTHY):
            if logger is not None:
                logger.warning(
                    '%s credential entry for device %s has no host pin; '
                    '%s=1 accepts it for migration only',
                    label, device_id, allow_unpinned_env)
            return
        suffix = ''
        if allow_unpinned_env:
            suffix = ('; set %s=1 only for a migration window'
                      % allow_unpinned_env)
        raise ProviderConfigurationError(
            '%s entry must include a host pin%s' % (env_name, suffix))

    if not isinstance(pin_host, str) or not pin_host.strip():
        raise ProviderConfigurationError(
            '%s entry host pin must be a non-empty string' % env_name)
    if normalise_host(pin_host) != normalise_host(expected_host):
        raise ProviderConfigurationError(
            'credential host pin does not match the device')


def normalise_address(value, *, error='credential address pin must be an IP literal'):
    """Return the canonical IP literal, or raise ProviderConfigurationError."""
    try:
        return str(ipaddress.ip_address(str(value)))
    except ValueError as exc:
        raise ProviderConfigurationError(error) from exc


def _verify_address_pin(entry, env_name, expected_address):
    """Validate an optional address pin against the literal that will dial."""
    pin_address = entry.get('address')
    if pin_address is None:
        return
    if not isinstance(pin_address, str):
        raise ProviderConfigurationError(
            '%s entry address pin must be a string' % env_name)
    normalised_pin = normalise_address(
        pin_address.strip(),
        error='%s entry address pin must be an IP literal' % env_name)
    if (expected_address is not None
            and normalised_pin != normalise_address(expected_address)):
        raise ProviderConfigurationError(
            'credential address pin does not match the destination')


def parse_credential_entry(store, device_id, env_name, expected_host,
                           expected_address=None, *, allow_unpinned_env=None,
                           label='credential', logger=None):
    """Return a validated raw entry for device_id, or None when absent.

    Single implementation for every provider: container shape, mandatory host
    pin (with the caller's optional migration flag) and optional address pin.
    Provider-specific fields are validated by the caller afterwards.
    """
    entry = entry_for_device(store, device_id, env_name)
    if entry is None:
        return None
    _verify_host_pin(entry, device_id, env_name, expected_host,
                     allow_unpinned_env=allow_unpinned_env, label=label,
                     logger=logger)
    _verify_address_pin(entry, env_name, expected_address)
    return entry
