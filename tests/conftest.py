import os

import pytest


@pytest.fixture(scope="session")
def app(tmp_path_factory):
    """Import the app only after pointing it at a disposable SQLite database."""
    db_path = tmp_path_factory.mktemp("data") / "test.sqlite"
    os.environ["DATABASE_URL"] = f"sqlite:///{db_path}"
    os.environ.setdefault("NEXUS_SECRET_KEY", "test-only-secret")
    os.environ.setdefault("NEXUS_TOTP_KEY", "dhF4s-708CUD3US2Hs8aN2VSJzDkRJQOF6Epx9GLkNc=")
    os.environ["NEXUS_SECURE_COOKIES"] = "0"
    os.environ.pop("NEXUS_ENV", None)
    # In-process counters are enough for tests; production rejects memory://.
    os.environ["RATELIMIT_STORAGE_URI"] = "memory://"
    os.environ["TRUSTED_PROXIES"] = "0"

    from app.main import app as flask_app
    from app.main import limiter

    flask_app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
    limiter.enabled = False
    result = flask_app.test_cli_runner().invoke(args=["db", "upgrade"])
    assert result.exit_code == 0, result.output
    yield flask_app


@pytest.fixture()
def client(app):
    return app.test_client()
