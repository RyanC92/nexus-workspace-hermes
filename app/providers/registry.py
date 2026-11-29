"""Process-local registry of native remote-desktop providers.

The map is a lookup table, not a session store: with gunicorn's two workers
(preload), each worker registers the built-ins once at import, and no
connection or credential state may live here. The concrete providers
self-register from app/providers/__init__.py (RDP in Task 5, VNC in Task 7),
not from app.main: registry -> rdp -> app.main would be an import cycle.
Importing the package therefore populates the map, and a protocol with no
entry still raises KeyError instead of silently returning a stub.
"""
from __future__ import annotations

from .base import RemoteProvider

PROVIDERS: dict[str, RemoteProvider] = {}


def _key(protocol: object) -> str:
    """Normalise a protocol name to its lower-case registry key."""
    if not isinstance(protocol, str):
        raise TypeError('protocol must be a string')
    key = protocol.strip().lower()
    if not key:
        raise ValueError('protocol must be a non-empty string')
    return key


def register_provider(name: str, provider: RemoteProvider) -> None:
    """Register `provider` under `name` (case-insensitive).

    A provider's declared `name` is its registry identity, so a mismatch is a
    programming error. Registering an existing name replaces the entry: the
    app registers built-ins once, and tests or a later provider override use
    the same hook.
    """
    key = _key(name)
    if not isinstance(provider, RemoteProvider):
        raise TypeError('provider must be a RemoteProvider')
    declared = getattr(provider, 'name', None)
    if declared != key:
        raise ValueError(
            'provider.name %r does not match registry key %r' % (declared, key))
    PROVIDERS[key] = provider


def get_provider(protocol: str) -> RemoteProvider:
    """Return the provider registered for `protocol`.

    Raises KeyError when no provider is registered: an unknown or not-yet-
    implemented protocol must fail closed at the gateway, never fall back to a
    default.
    """
    key = _key(protocol)
    try:
        return PROVIDERS[key]
    except KeyError:
        raise KeyError('no remote provider registered for %r' % key) from None
