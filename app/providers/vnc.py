"""noVNC server-side provider for the authenticated remote gateway.

Protocol: VNC, rendered by the noVNC web client pinned in
docs/assessments/2026-11-28-novnc-feasibility.md (NOVNC_PIN = v1.7.0).

This module owns only the Task 3 provider contract -- a static capability
declaration and resolution of a stored device into a dial-ready
ProviderTarget -- exactly like the IronRDP provider. Authentication,
authorisation, the authoritative use-time egress check and the byte transport
stay in app/remote_gateway.py. Nothing here imports Flask at module scope, so
the registry can register the built-in without a registry -> vnc -> app.main
cycle; the model access happens lazily inside build_target, in the caller's
request/app context.

Capabilities
------------
supports_resize is a static capability declaration, not a per-target probe:
the noVNC client can always scale or clip locally, and resizeSession is a
best-effort request negotiated by the RFB handshake at runtime (the target
must offer ExtendedDesktopSize). supports_clipboard is likewise an offer
(the RFB clipboard pseudo-encodings). supports_audio is False: noVNC has no
audio path (upstream novnc/noVNC#302 remains open).

Credentials
-----------
NEXUS stores no VNC credentials in the database. As with RDP, the deployment
supplies them per device through the server environment:

    NEXUS_VNC_CREDENTIALS='{"12": {"password": "...",
                                   "host": "vnc-box.corp.example"}}'

Each entry has a non-empty password and a mandatory host pin matching the
saved Device.host, so a copied or mis-keyed entry cannot authenticate against
a different device. An optional address pin must match the IP literal the
gateway actually dials at use time. A missing or mismatched pin is a
ProviderConfigurationError, fails closed before any dial, and is reported by
the gateway as provider_misconfigured rather than an egress refusal.

Unlike RDP there is no unpinned escape hatch: VNC is a new provider with no
legacy store to migrate, so every entry must be pinned from the start.

The credential is fetched and validated by build_target (a malformed store
fails closed before any dial) but is never attached to the target. It would be
handed to the gateway only, through credentials_for, for a future gateway-side
RFB handshake; it stays in process, is never logged and is never serialised
to a viewer. credentials_for is a gateway-only trust boundary: its intended
argument is ValidatedTarget.provider_target (with the already-loaded Device
for pinning), never anything assembled from a browser request.

Until that RFB bridge exists, credentials_for refuses a password entry
(RFB_AUTH_BRIDGE_WIRED is False): VNC Authentication is a challenge/response
the byte proxy cannot perform, so a provisioned password means the target
needs authentication NEXUS cannot supply. The provider raises
ProviderConfigurationError, the gateway reports provider_misconfigured and
closes the WebSocket 4403 before dialing. A password-protected VNC target is
therefore refused before its greeting is forwarded and no credential material
leaves the server process.
"""
from __future__ import annotations

import json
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
CREDENTIALS_ENV = 'NEXUS_VNC_CREDENTIALS'

#: Destination port. 5900 is the first VNC whitelist entry in app/egress.py.
DEFAULT_PORT = 5900

#: No gateway-side RFB authentication bridge exists in this release. VNC
#: Authentication is a challenge/response the byte proxy cannot perform, so a
#: credential entry is unusable: the provider refuses it instead of letting
#: the proxy forward an RFB greeting to a viewer that can never answer the
#: challenge. Set True only together with a real bridge and its tests.
RFB_AUTH_BRIDGE_WIRED = False


@dataclass(frozen=True)
class VNCCredentials:
    """Server-side RFB authentication material for one VNC device.

    The password is excluded from repr so an accidental log or traceback
    cannot leak it; callers must still treat the value as a secret. VNC
    Authentication is password-only, so there is no username or domain field.
    """

    password: str = field(repr=False)

    def __post_init__(self):
        if not isinstance(self.password, str) or not self.password.strip():
            raise ProviderConfigurationError(
                'credential password must be a non-empty string')


def load_credentials(device_id, expected_host, expected_address=None):
    """Load the server-side credential for device_id (gateway use only).

    Unset/empty store -> None. A malformed, unpinned or mis-pinned store raises
    ProviderConfigurationError so the caller fails closed instead of
    connecting with material meant for another host. Error messages never
    contain store values.

    The store container, host pin and address pin are parsed by the shared
    app/providers/credentials.py helper (Task 7 finding 2); this function owns
    only VNC's field rule. allow_unpinned_env is deliberately omitted: unlike
    RDP there is no legacy VNC store, so an unpinned entry is always refused.
    """
    store = load_credential_store(CREDENTIALS_ENV)
    if store is None:
        return None
    entry = parse_credential_entry(
        store, device_id, CREDENTIALS_ENV, expected_host,
        expected_address=expected_address)
    if entry is None:
        return None

    password = entry.get('password')
    if not isinstance(password, str) or not password.strip():
        raise ProviderConfigurationError(
            '%s entry must include a non-empty password' % CREDENTIALS_ENV)
    return VNCCredentials(password=password)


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


class NoVNCProvider(RemoteProvider):
    """VNC provider: bare-literal target plus server-held RFB credentials."""

    name = 'vnc'

    def capabilities(self):
        """Static noVNC 1.7 offers; never derived from a live session.

        Resize and clipboard are protocol-level offers (remote resize is
        negotiated per session and falls back to client-side scaling). VNC has
        no audio path in noVNC, so supports_audio stays False.
        """
        return ProviderCapabilities(
            protocol=self.name,
            supports_resize=True,
            supports_clipboard=True,
            supports_audio=False,
        )

    def build_target(self, device_id):
        """Resolve a stored VNC device id into a dial-ready target."""
        # Lazy import: app.main imports this package, so a module-level import
        # would create a cycle.
        from ..main import Device, db

        device = db.session.get(Device, device_id)
        if device is None:
            raise KeyError('unknown device %r' % (device_id,))
        return self._target_from_device(device)

    def build_target_for_device(self, device):
        """Use the gateway's already-loaded Device row (no second DB read)."""
        from ..main import Device

        if not isinstance(device, Device):
            raise TypeError('device must be a Device row')
        return self._target_from_device(device)

    def _target_from_device(self, device):
        """Resolve one Device row; callers own the row read/authorisation.

        Runs the provider-side egress check and validates the credential
        entry's shape and mandatory host pin. The address pin is deliberately
        checked later, by credentials_for, against the literal the gateway
        actually dials.
        """
        if str(device.protocol or '').strip().upper() != self.name.upper():
            raise ValueError('device is not a VNC device')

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
        # attached to the target; the gateway asks credentials_for() at
        # handshake time, which verifies the address pin against the dialed
        # literal and refuses a password entry until the RFB bridge exists.
        load_credentials(int(device.id), device.host)

        return ProviderTarget(
            device_id=int(device.id),
            protocol=self.name,
            ip_literal=ip_literal,
            port=port,
        )

    def verify_dial_literal(self, target, device, ip_literal):
        """Fail closed when the stored credential cannot be used for this dial.

        Covers a mismatched address pin and the unsupported password/RFB
        authentication path, so the gateway reports provider_misconfigured
        before it dials.
        """
        self.credentials_for(target, device, ip_literal)

    def credentials_for(self, target, device, dial_literal):
        """Return server-side credentials for the gateway, or None.

        Trust boundary: this is gateway-only. Call it with the authorised
        ValidatedTarget.provider_target, the already-loaded Device row, and
        ValidatedTarget.ip_literal (the literal the gateway dialed). Never call
        it with browser-derived data, and never return or serialise the result
        to a viewer (the target itself is secret-free by design).

        Fail closed while no RFB bridge is wired: VNC Authentication needs a
        server-side challenge/response the byte proxy does not implement, so a
        provisioned password entry is refused as a configuration error after
        the host/address pins are validated. The gateway maps that to
        provider_misconfigured and closes 4403 before dialing, so the target's
        greeting is never forwarded and the password never leaves this
        process.
        """
        if not isinstance(target, ProviderTarget):
            raise TypeError('target must be a ProviderTarget')
        if str(target.protocol).strip().lower() != self.name:
            raise ValueError('target is not a VNC target')

        from ..main import Device

        if not isinstance(device, Device):
            raise ProviderConfigurationError(
                'credential lookup requires the loaded Device row')
        if int(device.id) != int(target.device_id):
            raise ProviderConfigurationError(
                'device row does not match the credential target')

        literal = normalise_address(dial_literal)

        credentials = load_credentials(target.device_id, device.host,
                                       expected_address=literal)
        if credentials is not None and not RFB_AUTH_BRIDGE_WIRED:
            raise ProviderConfigurationError(
                'password-protected VNC is not supported: the RFB '
                'authentication bridge is not wired')
        return credentials

    def close_target(self, target):
        """No per-target resources are held; the ABC hook stays a no-op."""
        return None
