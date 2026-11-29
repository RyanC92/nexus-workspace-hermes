"""Provider contract and registry tests (Task 3).

A provider is the per-protocol adapter between a native viewer and the Flask
app: it declares static capability flags and resolves a stored device into a
dial-ready target. AuthZ, server sessions, egress dialing and byte proxying
belong to the gateway, never to this layer.

These tests use an in-memory fake provider and no Flask app, so they stay fast
and independent of the SQLite/PostgreSQL parity suite.
"""
import os
import tempfile
from dataclasses import FrozenInstanceError

# tests/conftest.py imports app.main for its rate-limit reset fixture. Point
# that import at a disposable database before it runs, following the same
# convention as the other test modules. Providers import no Flask code.
_TEST_DIR = tempfile.mkdtemp(prefix='nexus-provider-tests-')
os.environ.setdefault(
    'DATABASE_URL',
    os.environ.get('NEXUS_TEST_DATABASE_URL')
    or 'sqlite:///' + os.path.join(_TEST_DIR, 'test.sqlite'))
os.environ.setdefault('NEXUS_SECRET_KEY', 'test-secret-key-not-for-production')
os.environ.setdefault('NEXUS_SECURE_COOKIES', '0')

import pytest  # noqa: E402

from app.providers.base import (  # noqa: E402
    AUDIT_REMOTE_CONNECT,
    AUDIT_REMOTE_DISCONNECT,
    AUDIT_REMOTE_EVENTS,
    AUDIT_REMOTE_INPUT,
    AUDIT_REMOTE_RESIZE,
    ProviderCapabilities,
    ProviderTarget,
    RemoteProvider,
)
from app.providers.registry import get_provider, register_provider  # noqa: E402


class FakeProvider(RemoteProvider):
    """Stub implementation used only by these contract tests."""

    name = 'fake-test'

    def __init__(self):
        self.closed = []

    def capabilities(self):
        return ProviderCapabilities(
            protocol=self.name,
            supports_resize=True,
            supports_clipboard=True,
            supports_audio=False,
        )

    def build_target(self, device_id):
        return ProviderTarget(
            device_id=device_id,
            protocol=self.name,
            ip_literal='203.0.113.10',
            port=3389,
        )

    def close_target(self, target):
        self.closed.append(target)


@pytest.fixture(autouse=True)
def fake_registry(monkeypatch):
    """Start every test with a clean registry holding only the fake provider."""
    from app.providers import registry

    monkeypatch.setattr(registry, 'PROVIDERS', {})
    registry.register_provider('fake-test', FakeProvider())


def test_registry_roundtrip():
    register_provider('fake-test', FakeProvider())
    assert get_provider('fake-test').name == 'fake-test'


def test_unknown_protocol_raises():
    with pytest.raises(KeyError):
        get_provider('no-such-protocol-xyz')


def test_capability_shape():
    caps = get_provider('fake-test').capabilities()
    assert (caps.protocol, caps.supports_resize) == ('fake-test', True)
    assert caps.supports_clipboard is True
    assert caps.supports_audio is False


def test_provider_is_abstract():
    with pytest.raises(TypeError):
        RemoteProvider()


def test_capabilities_are_static_declarations():
    """supports_resize describes the provider, not a live session.

    Viewers can always scale/clip locally; remote resize is negotiated per
    session at runtime, so capabilities must not depend on a target or session.
    Two different targets must not change the declaration, and the frozen
    value cannot be mutated per connection.
    """
    provider = get_provider('fake-test')
    before = provider.capabilities()
    provider.build_target(1)
    provider.build_target(2)
    assert provider.capabilities() == before
    assert before.supports_resize is True
    with pytest.raises(FrozenInstanceError):
        before.supports_resize = False


def test_target_is_dial_ready_and_secret_free():
    provider = get_provider('fake-test')
    target = provider.build_target(42)
    assert isinstance(target, ProviderTarget)
    assert (target.device_id, target.protocol, target.ip_literal, target.port) == (
        42, 'fake-test', '203.0.113.10', 3389)
    # Credentials stay in the gateway; a target is address metadata only.
    assert not any(
        token in name.lower()
        for name in vars(target)
        for token in ('password', 'secret', 'credential', 'auth')
    )
    provider.close_target(target)
    assert provider.closed == [target]


def test_registry_normalises_protocol_case():
    assert get_provider('FAKE-TEST').name == 'fake-test'


def test_registry_reregistration_replaces_identity():
    """Registration is an explicit override: the latest provider wins."""
    first = FakeProvider()
    second = FakeProvider()
    register_provider('fake-test', first)
    assert get_provider('fake-test') is first
    register_provider('fake-test', second)
    assert get_provider('fake-test') is second


def test_target_requires_an_ip_literal():
    """A hostname in ip_literal would cause a second, rebindable lookup."""
    with pytest.raises(ValueError):
        ProviderTarget(device_id=1, protocol='fake-test',
                       ip_literal='rdp-host.local', port=3389)
    with pytest.raises(TypeError):
        ProviderTarget(device_id=1, protocol='fake-test',
                       ip_literal=None, port=3389)
    # Both address families are accepted.
    ProviderTarget(device_id=1, protocol='fake-test',
                   ip_literal='2001:db8::10', port=3389)


def test_target_port_must_be_in_range():
    for bad_port in (0, -1, 65536, True, '3389'):
        with pytest.raises((ValueError, TypeError)):
            ProviderTarget(device_id=1, protocol='fake-test',
                           ip_literal='203.0.113.10', port=bad_port)
    assert ProviderTarget(device_id=1, protocol='fake-test',
                          ip_literal='203.0.113.10', port=65535).port == 65535


def test_registry_rejects_provider_name_mismatch():
    class Misnamed(FakeProvider):
        name = 'other-name'

    with pytest.raises(ValueError):
        register_provider('fake-test', Misnamed())


def test_audit_event_names_are_stable():
    assert (AUDIT_REMOTE_CONNECT, AUDIT_REMOTE_INPUT, AUDIT_REMOTE_RESIZE,
            AUDIT_REMOTE_DISCONNECT) == (
                'remote.connect', 'remote.input', 'remote.resize',
                'remote.disconnect')
    assert AUDIT_REMOTE_EVENTS == frozenset({
        'remote.connect', 'remote.input', 'remote.resize', 'remote.disconnect',
    })
