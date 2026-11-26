"""Readiness probe tests.

No test opens a network connection: Redis is either disabled (memory://) or
monkeypatched. The probe must never echo a configured URI or credentials.
"""
import redis

from app import main as main_module


def test_readyz_ok_with_db_and_disabled_redis(client):
    response = client.get("/readyz")
    assert response.status_code == 200
    assert response.get_json() == {"status": "ok", "checks": {"db": "ok", "redis": "disabled"}}
    assert response.headers["Cache-Control"] == "no-store"


def test_readyz_is_exempt_from_default_rate_limit(client, app):
    """125 requests exceed the 120/min default; exemption must keep them 200."""
    limiter = main_module.limiter
    with app.app_context():
        limiter.reset()
    limiter.enabled = True
    try:
        for _ in range(125):
            response = client.get("/readyz")
            assert response.status_code == 200
    finally:
        limiter.enabled = False
        with app.app_context():
            limiter.reset()


def test_readyz_503_when_db_down(client, monkeypatch):
    monkeypatch.setattr(main_module, "_database_ready", lambda: False)
    response = client.get("/readyz")
    assert response.status_code == 503
    assert response.get_json() == {"status": "unavailable", "checks": {"db": "fail", "redis": "disabled"}}


def test_database_ready_returns_false_on_error(app, monkeypatch):
    def broken_select(*args, **kwargs):
        raise RuntimeError("database unavailable")

    monkeypatch.setattr(main_module, "select", broken_select)
    with app.app_context():
        assert main_module._database_ready() is False


def test_redis_ready_disabled_for_memory_uri():
    assert main_module._redis_ready("memory://") == "disabled"
    assert main_module._redis_ready("") == "disabled"


def test_readyz_503_when_redis_unreachable_without_leaking_uri(client, monkeypatch):
    uri = "redis://:topsecret@redis:6379/0"
    monkeypatch.setenv("RATELIMIT_STORAGE_URI", uri)

    def refuse(*args, **kwargs):
        raise ConnectionError("could not connect to " + uri)

    monkeypatch.setattr(redis.Redis, "from_url", refuse)
    response = client.get("/readyz")
    assert response.status_code == 503
    assert response.get_json() == {"status": "unavailable", "checks": {"db": "ok", "redis": "fail"}}
    body = response.get_data(as_text=True)
    for fragment in ("topsecret", "redis://", "6379", "could not connect"):
        assert fragment not in body


def test_readyz_ok_with_shared_redis_backend(client, monkeypatch):
    monkeypatch.setenv("RATELIMIT_STORAGE_URI", "redis://redis:6379/0")

    class FakeClient:
        def ping(self):
            return True

    monkeypatch.setattr(redis.Redis, "from_url", lambda *args, **kwargs: FakeClient())
    response = client.get("/readyz")
    assert response.status_code == 200
    assert response.get_json() == {"status": "ok", "checks": {"db": "ok", "redis": "ok"}}
