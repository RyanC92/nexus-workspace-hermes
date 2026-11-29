"""IronRDP server-side provider for the authenticated remote gateway.

Protocol: RDP, rendered by the IronRDP web client pinned in
docs/assessments/2026-11-28-ironrdp-feasibility.md (ironrdp-v0.17.0).

This module owns only the Task 3 provider contract -- a static capability
declaration and resolution of a stored device into a dial-ready
ProviderTarget. Authentication, authorisation, the authoritative use-time
egress check and the byte transport stay in app/remote_gateway.py. Nothing
here imports Flask at module scope, so the registry can register the built-in
without going through app.main (a registry -> rdp -> app.main cycle); the
model access happens lazily inside build_target, in the caller's request/app
context.

Credentials
-----------
NEXUS stores no RDP credentials in the database (docs/secrets.md): the
deployment supplies them per device through the server environment, following
the release's env-now/KMS-later decision:

The value is a JSON object keyed by device id. Each entry must contain a
non-empty username, a mandatory `host` pin, and either a non-empty password or
an explicit `"passwordless": true` (a blank password is never accepted by
accident):

    NEXUS_RDP_CREDENTIALS='{"12": {"username": "operator",
                                   "password": "...",
                                   "domain": "CORP",
                                   "host": "rdp-box.corp.example"}}'

The mandatory `host` pin must match the saved Device.host, so a copied or
mis-keyed entry cannot authenticate against a different device. `address`
(optional) must match the IP literal the gateway actually dials at use time;
the gateway verifies it after its authoritative re-resolution. A missing or
mismatched pin is a ProviderConfigurationError, fails closed before any dial,
and is reported by the gateway as provider_misconfigured rather than an egress
refusal.

Escape hatch: `NEXUS_RDP_ALLOW_UNPINNED=1` accepts an entry without a `host`
pin and logs a warning. It exists only for a migration window; remove it once
every entry is pinned.

build_target fetches and validates the entry (a malformed store fails closed
before any dial) but never attaches it to the target. Credential material is
handed to the gateway only, through credentials_for, for the NLA handshake; it
stays in process, is never logged and is never serialised to a viewer.
credentials_for is a gateway-only trust boundary: its intended argument is
ValidatedTarget.provider_target (with the already-loaded Device for pinning),
never anything assembled from a browser request or returned to the viewer.
Task 9 owns the operational runbook entry for this variable.
"""
from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field

from ..egress import resolve_validated_address
from .base import (
    ProviderCapabilities,
    ProviderConfigurationError,
    ProviderTarget,
    RemoteProvider,
)
from .credentials import (
    load_credential_store,
    normalise_address,
    parse_credential_entry,
)

#: Environment variable holding the server-side credential store.
CREDENTIALS_ENV = 'NEXUS_RDP_CREDENTIALS'

#: Migration-only escape hatch that accepts an entry without a host pin.
ALLOW_UNPINNED_ENV = 'NEXUS_RDP_ALLOW_UNPINNED'

#: Destination port. RDP's only whitelisted egress port (app/egress.py).
DEFAULT_PORT = 3389

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class RDPCredentials:
    """Server-side NLA credential material for one RDP device.

    The password is excluded from repr so an accidental log or traceback
    cannot leak it; callers must still treat the value as a secret.
    `passwordless` records the explicit opt-out of a password: an entry with
    neither a password nor that flag is rejected, so a missing password cannot
    silently become an unauthenticated connection.
    """

    username: str
    password: str = field(repr=False)
    domain: str = ''
    passwordless: bool = False

    def __post_init__(self):
        if not isinstance(self.username, str) or not self.username.strip():
            raise ProviderConfigurationError(
                'credential username must be a non-empty string')
        if not isinstance(self.password, str):
            raise ProviderConfigurationError('credential password must be a string')
        if not isinstance(self.domain, str):
            raise ProviderConfigurationError('credential domain must be a string')
        if not isinstance(self.passwordless, bool):
            raise ProviderConfigurationError(
                'credential passwordless must be a bool')
        if self.passwordless:
            if self.password:
                raise ProviderConfigurationError(
                    'a passwordless credential must not carry a password')
        elif not self.password.strip():
            raise ProviderConfigurationError(
                'credential password must be non-empty, or set passwordless')


def load_credentials(device_id, expected_host, expected_address=None):
    """Load the server-side credential for device_id (gateway use only).

    Unset/empty store -> None. A malformed, unpinned or mis-pinned store raises
    ProviderConfigurationError so the caller fails closed instead of
    connecting with material meant for another host. Error messages never
    contain store values.

    The store container, host pin and address pin are parsed by the shared
    app/providers/credentials.py helper (Task 7 finding 2); this function owns
    only RDP's field rules. expected_host is the already-authorised device
    host and is mandatory for every entry (unless the NEXUS_RDP_ALLOW_UNPINNED
    escape hatch is set). expected_address is the dialed literal; the gateway
    supplies it after its authoritative re-resolution so an address pin is
    checked against the address that is actually connected to.
    """
    store = load_credential_store(CREDENTIALS_ENV)
    if store is None:
        return None
    entry = parse_credential_entry(
        store, device_id, CREDENTIALS_ENV, expected_host,
        expected_address=expected_address,
        allow_unpinned_env=ALLOW_UNPINNED_ENV, label='RDP', logger=logger)
    if entry is None:
        return None

    username = entry.get('username')
    password = entry.get('password', '')
    domain = entry.get('domain', '')
    passwordless = entry.get('passwordless', False)
    if not isinstance(username, str) or not username.strip():
        raise ProviderConfigurationError(
            '%s entry is missing a username' % CREDENTIALS_ENV)
    if not isinstance(password, str):
        raise ProviderConfigurationError(
            '%s entry password must be a string' % CREDENTIALS_ENV)
    if not isinstance(domain, str):
        raise ProviderConfigurationError(
            '%s entry domain must be a string' % CREDENTIALS_ENV)
    if not isinstance(passwordless, bool):
        raise ProviderConfigurationError(
            '%s entry passwordless must be a bool' % CREDENTIALS_ENV)
    return RDPCredentials(username=username, password=password, domain=domain,
                          passwordless=passwordless)


def _stored_addresses(device):
    """Create-time pinned answers, or None when the device was not pinned.

    Mirrors app/remote_gateway.py: corrupt pin data fails closed rather than
    silently re-resolving the host under a fresh policy answer.
    """
    raw = device.validated_addresses
    if raw is None or raw == '':
        return None
    try:
        parsed = json.loads(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError('stored destination data is invalid') from exc
    if not isinstance(parsed, (list, tuple)):
        raise ValueError('stored destination data is invalid')
    return tuple(str(item) for item in parsed)


class IronRDPProvider(RemoteProvider):
    """RDP provider: bare-literal target plus server-held NLA credentials."""

    name = 'rdp'

    def capabilities(self):
        """Static IronRDP 0.17 offers; never derived from a live session.

        Resize and clipboard are protocol-level offers (remote resize is still
        negotiated per session). Audio is output-only in the web client
        (RDPSND); microphone capture is unsupported and not represented by
        this flag.
        """
        return ProviderCapabilities(
            protocol=self.name,
            supports_resize=True,
            supports_clipboard=True,
            supports_audio=True,
        )

    def build_target(self, device_id):
        """Resolve a stored RDP device id into a dial-ready target."""
        # Lazy import: app.main imports this package, so a module-level import
        # would create a cycle.
        from ..main import Device, db

        device = db.session.get(Device, device_id)
        if device is None:
            raise KeyError('unknown device %r' % (device_id,))
        return self._target_from_device(device)

    def build_target_for_device(self, device):
        """Use the gateway's already-loaded Device row (no second DB read)."""
        # Lazy import keeps the registry -> rdp -> app.main cycle closed.
        from ..main import Device

        if not isinstance(device, Device):
            raise TypeError('device must be a Device row')
        return self._target_from_device(device)

    def _target_from_device(self, device):
        """Resolve one Device row; callers own the row read/authorisation.

        Runs the provider-side egress check and validates the credential
        entry's shape and mandatory host pin. The address pin is deliberately
        checked later, by verify_dial_literal/credentials_for, against the
        literal the gateway actually dials: a round-robin answer resolved here
        may differ from the gateway's authoritative use-time answer.
        """
        if str(device.protocol or '').strip().upper() != self.name.upper():
            raise ValueError('device is not an RDP device')

        port = DEFAULT_PORT
        stored = _stored_addresses(device)
        # Keyword form is deliberate: the signature is (host, protocol, port,
        # stored). A positional (host, port) call would put the port into
        # protocol and make the check meaningless.
        ip_literal = resolve_validated_address(
            device.host, protocol=self.name, port=port, stored=stored)
        if not ip_literal:
            raise ValueError('destination refused by egress policy')

        # Fetch server-side credentials now so a malformed, unpinned or
        # mis-keyed store fails closed before the gateway dials. They are not
        # attached to the target; the gateway asks credentials_for() at NLA
        # time and verifies the address pin against the dialed literal.
        load_credentials(int(device.id), device.host)

        return ProviderTarget(
            device_id=int(device.id),
            protocol=self.name,
            ip_literal=ip_literal,
            port=port,
        )

    def verify_dial_literal(self, target, device, ip_literal):
        """Fail closed when the credential address pin is not the dial literal.

        The gateway calls this after its authoritative use-time re-resolution
        and before dialing, so a pin is compared with the address actually
        connected to rather than the provider's separate lookup.
        """
        self.credentials_for(target, device, ip_literal)

    def credentials_for(self, target, device, dial_literal):
        """Return server-side credentials for the gateway, or None.

        Trust boundary: this is gateway-only. Call it with the authorised
        ValidatedTarget.provider_target, the already-loaded Device row, and
        ValidatedTarget.ip_literal (the literal the gateway dialed). Never call
        it with browser-derived data, and never return or serialise the result
        to a viewer (the target itself is secret-free by design).

        Both device and dial_literal are required: without the row the host pin
        cannot be checked, and without the dialed literal an address pin could
        be compared with the wrong answer. A missing row fails closed.
        """
        if not isinstance(target, ProviderTarget):
            raise TypeError('target must be a ProviderTarget')
        if str(target.protocol).strip().lower() != self.name:
            raise ValueError('target is not an RDP target')

        # Lazy import keeps the registry -> rdp -> app.main cycle closed.
        from ..main import Device

        if not isinstance(device, Device):
            raise ProviderConfigurationError(
                'credential lookup requires the loaded Device row')
        if int(device.id) != int(target.device_id):
            raise ProviderConfigurationError(
                'device row does not match the credential target')

        literal = normalise_address(dial_literal)

        return load_credentials(target.device_id, device.host,
                                expected_address=literal)

    def close_target(self, target):
        """No per-target resources are held; the ABC hook stays a no-op."""
        return None
