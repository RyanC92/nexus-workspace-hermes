"""Common interface for native remote-desktop providers.

A provider adapts one protocol (RDP via IronRDP, VNC via noVNC) to the gateway
and views. It owns two things only:

* a static capability declaration (:class:`ProviderCapabilities`), and
* resolution of a stored device into a dial-ready target
  (:class:`ProviderTarget`).

Everything security-relevant -- server-session lookup, `require_group_perm`,
the egress check at connect time, credential use and the byte proxy -- lives in
the authenticated gateway. Providers never authenticate a user, and no
credential is part of a target or any other object returned to callers outside
the gateway. This module therefore imports no Flask or app.main code.

Capability flags are static per-provider declarations, Moonlight-compatible in
shape. `supports_resize` means the provider *offers* remote resize; the client
can always scale or clip the canvas locally, and each session negotiates
whether the remote host actually honours a resize request. The flag must not be
read as "resize is guaranteed" or derived from live session state.
"""
from __future__ import annotations

import ipaddress
from abc import ABC, abstractmethod
from dataclasses import dataclass

# Audit event names the gateway emits. Constants here keep the gateway and the
# providers from drifting; the audit writer itself stays in app.main.
AUDIT_REMOTE_CONNECT = 'remote.connect'
# Input auditing, when Tasks 6/7 wire it, is aggregate/sampled: at most one
# row per session per interval carrying an event count, never one row per
# keypress or pointer move. Connect, resize and disconnect stay per-event.
AUDIT_REMOTE_INPUT = 'remote.input'
AUDIT_REMOTE_RESIZE = 'remote.resize'
AUDIT_REMOTE_DISCONNECT = 'remote.disconnect'
AUDIT_REMOTE_EVENTS = frozenset({
    AUDIT_REMOTE_CONNECT,
    AUDIT_REMOTE_INPUT,
    AUDIT_REMOTE_RESIZE,
    AUDIT_REMOTE_DISCONNECT,
})


@dataclass(frozen=True)
class ProviderCapabilities:
    """Static capability declaration for one protocol.

    `supports_resize` is best-effort: local scale/clip is always available and
    remote resize is negotiated per session, so this flag says only that the
    provider can request it. Clipboard and audio are protocol-level offers in
    the same sense.
    """

    protocol: str
    supports_resize: bool = False
    supports_clipboard: bool = False
    supports_audio: bool = False

    def __post_init__(self):
        if not isinstance(self.protocol, str) or not self.protocol.strip():
            raise ValueError('protocol must be a non-empty string')
        for flag in ('supports_resize', 'supports_clipboard', 'supports_audio'):
            if not isinstance(getattr(self, flag), bool):
                raise TypeError('%s must be a bool' % flag)


@dataclass(frozen=True)
class ProviderTarget:
    """A dial-ready endpoint owned by one device.

    `ip_literal` is the address the gateway must dial. Providers resolve the
    device host through app.egress at build time and return the validated
    literal; handing the gateway a hostname would allow a second, rebindable
    resolution. Credentials and other secrets do not belong here.
    """

    device_id: int
    protocol: str
    ip_literal: str
    port: int

    def __post_init__(self):
        # A hostname here would force a second, rebindable DNS lookup at dial
        # time, so only an address literal is a valid target. Frozen without
        # slots: Task 5 asserts target.__dict__ contains no secret keys.
        if not isinstance(self.ip_literal, str):
            raise TypeError('ip_literal must be an IP address string')
        try:
            ipaddress.ip_address(self.ip_literal)
        except ValueError as exc:
            raise ValueError('ip_literal must be an IP address') from exc
        if isinstance(self.port, bool) or not isinstance(self.port, int):
            raise TypeError('port must be an int')
        if not 0 < self.port < 65536:
            raise ValueError('port must be between 1 and 65535')


class ProviderConfigurationError(ValueError):
    """A provider's server-side configuration or credential store is invalid.

    Raised by a provider when it cannot form a trustworthy target/session from
    deployment configuration (for example a malformed or mismatched
    NEXUS_RDP_CREDENTIALS entry). It subclasses ValueError so callers that
    already refuse a malformed provider target keep failing closed, while the
    gateway can map it to a distinct ProviderMisconfigured audit reason instead
    of reporting an egress refusal.
    """


class RemoteProvider(ABC):
    """One remote protocol behind the authenticated WebSocket gateway."""

    #: Registry identity and protocol name (lower-case, Moonlight-compatible).
    name: str

    @abstractmethod
    def capabilities(self) -> ProviderCapabilities:
        """Return this provider's static capability declaration."""

    @abstractmethod
    def build_target(self, device_id: int) -> ProviderTarget:
        """Resolve a stored device into a dial-ready target.

        Implementations must run the egress check and return the literal they
        resolved. Any credential loaded here stays in process and is used by
        the gateway only; it must never be returned to a viewer.
        """

    def build_target_for_device(self, device) -> ProviderTarget:
        """Resolve an already-loaded Device row into a dial-ready target.

        The gateway loads the Device once for authorisation and passes that row
        here, so a provider that also needs the row (for example to pin the
        credential store to the saved host) does not perform a second database
        read. The default keeps the original provider contract: delegate to
        build_target(device.id). Providers with a cheaper use for the row may
        override this method; the int-taking build_target stays the ABC entry
        point used by older callers and tests.
        """
        return self.build_target(device.id)

    @abstractmethod
    def close_target(self, target: ProviderTarget) -> None:
        """Release resources associated with `target` after disconnect."""
