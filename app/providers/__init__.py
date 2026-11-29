"""Native remote-desktop providers behind one interface (RDP, VNC).

Importing this package registers the built-in providers. Registration lives
here rather than in app.main so the dependency direction stays
app.main -> app.providers, and never registry -> rdp -> app.main (a cycle:
app.main imports this package before its models exist).
"""
from .base import (AUDIT_REMOTE_CONNECT, AUDIT_REMOTE_DISCONNECT,
                   AUDIT_REMOTE_EVENTS, AUDIT_REMOTE_INPUT, AUDIT_REMOTE_RESIZE,
                   ProviderCapabilities, ProviderTarget, RemoteProvider)
from .registry import PROVIDERS, get_provider, register_provider
from .rdp import IronRDPProvider
from .vnc import NoVNCProvider

#: Built-in providers, registered once per process at import. Tests isolate
#: the registry by replacing registry.PROVIDERS.
register_provider('rdp', IronRDPProvider())
register_provider('vnc', NoVNCProvider())

__all__ = [
    'IronRDPProvider',
    'NoVNCProvider',
    'AUDIT_REMOTE_CONNECT',
    'AUDIT_REMOTE_DISCONNECT',
    'AUDIT_REMOTE_EVENTS',
    'AUDIT_REMOTE_INPUT',
    'AUDIT_REMOTE_RESIZE',
    'PROVIDERS',
    'ProviderCapabilities',
    'ProviderTarget',
    'RemoteProvider',
    'get_provider',
    'register_provider',
]
