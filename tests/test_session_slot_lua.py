"""Session-slot Lua scripts executed by a real Redis server.

Every other session-slot test runs against tests/remote_support.py FakeRedis,
which re-implements SESSION_SLOT_ADMIT_SCRIPT and SESSION_SLOT_RELEASE_SCRIPT
in Python. Nothing there proves the scripts themselves parse, that Redis
returns the numbers the gateway expects, or that EXPIRE inside a MULTI-free
EVAL really attaches the TTL. These tests send the exact script bodies
app.remote_gateway uses to a real server.

Opt in with a disposable Redis; the tests are skipped otherwise:

    NEXUS_TEST_REDIS_URL=redis://127.0.0.1:6379/15 python -m pytest -q tests/test_session_slot_lua.py

Only unique, test-owned keys are written and deleted; the database is never
flushed, so a shared local Redis is not damaged.

Not covered here: the admit script's EXPIRE-failure fallback (-2). A real
Redis cannot be made to fail EXPIRE inside the script without DEBUG or ACL
tricks, so that branch is reproduced by the ExpireRefusingRedis double in
tests/test_remote_gateway.py instead.
"""
import os
import uuid

import pytest

import app.remote_gateway as gateway

REDIS_URL = os.environ.get('NEXUS_TEST_REDIS_URL', '').strip()

pytestmark = pytest.mark.skipif(
    not REDIS_URL,
    reason='set NEXUS_TEST_REDIS_URL to a disposable Redis to run the Lua '
           'script tests')


@pytest.fixture()
def real_store():
    """A live Redis client, or a clean skip when none is reachable."""
    redis = pytest.importorskip('redis')
    client = redis.Redis.from_url(
        REDIS_URL, decode_responses=True,
        socket_connect_timeout=1, socket_timeout=2)
    try:
        client.ping()
    except Exception as exc:  # noqa: BLE001 - any failure means "not available"
        pytest.skip('Redis at NEXUS_TEST_REDIS_URL is unreachable: %s' % exc)
    return client


def test_admit_and_release_scripts_run_on_real_redis(real_store):
    """Fresh key: admit=1 with a 3600s TTL, cap+1=-1, release decrements."""
    key = 'nexus:test:session-slots:%s' % uuid.uuid4().hex
    cap = 2
    ttl = gateway.SESSION_SLOT_TTL_SECONDS
    try:
        assert real_store.exists(key) == 0

        # No key: the first admit INCRs to 1 and attaches the one-hour TTL.
        first = real_store.eval(
            gateway.SESSION_SLOT_ADMIT_SCRIPT, 1, key, cap, ttl)
        assert first == 1
        assert real_store.get(key) == '1'
        # Redis TTL counts whole seconds, so the value is 3600 or one less
        # depending on whether the second ticked over between calls.
        assert real_store.ttl(key) in (ttl - 1, ttl)

        # A second admit within the cap is counted, not refused.
        second = real_store.eval(
            gateway.SESSION_SLOT_ADMIT_SCRIPT, 1, key, cap, ttl)
        assert second == 2
        assert real_store.get(key) == '2'

        # cap + 1: the script undoes its own increment and returns -1.
        third = real_store.eval(
            gateway.SESSION_SLOT_ADMIT_SCRIPT, 1, key, cap, ttl)
        assert third == -1
        assert real_store.get(key) == '2'

        # Release is the atomic DECR: 2 -> 1, the key survives.
        released = real_store.eval(
            gateway.SESSION_SLOT_RELEASE_SCRIPT, 1, key)
        assert released == 1
        assert real_store.get(key) == '1'

        # The next release reaches zero: the key stays at 0 (a sibling may
        # still be about to admit), it is not deleted.
        last = real_store.eval(
            gateway.SESSION_SLOT_RELEASE_SCRIPT, 1, key)
        assert last == 0
        assert real_store.get(key) == '0'

        # One more stray release would reach -1; the script deletes the key
        # instead of leaving a negative counter behind.
        stray = real_store.eval(
            gateway.SESSION_SLOT_RELEASE_SCRIPT, 1, key)
        assert stray == 0
        assert real_store.exists(key) == 0
    finally:
        real_store.delete(key)


def test_gateway_admits_the_cap_through_real_redis(real_store, monkeypatch):
    """The production helpers enforce the cap with the real scripts."""
    uid = 900000 + uuid.uuid4().int % 99999
    key = gateway._session_slot_key(uid)
    monkeypatch.setattr(gateway, '_session_store', lambda: real_store)
    monkeypatch.setattr(gateway, 'max_sessions_per_user', lambda: 2)
    try:
        real_store.delete(key)
        assert gateway._acquire_session_slot(uid) is True
        assert gateway._acquire_session_slot(uid) is True
        assert gateway._acquire_session_slot(uid) is False
        assert gateway.active_sessions_for_user(uid) == 2
        assert real_store.ttl(key) in (
            gateway.SESSION_SLOT_TTL_SECONDS - 1,
            gateway.SESSION_SLOT_TTL_SECONDS)

        gateway._release_session_slot(uid)
        assert gateway.active_sessions_for_user(uid) == 1
    finally:
        real_store.delete(key)
