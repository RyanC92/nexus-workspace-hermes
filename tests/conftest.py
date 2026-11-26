import os

import pytest


@pytest.fixture(scope="session")
def app(tmp_path_factory):
    """Import the app only after pointing it at a disposable SQLite database."""
    db_path = tmp_path_factory.mktemp("data") / "test.sqlite"
    os.environ["DATABASE_URL"] = f"sqlite:///{db_path}"
    os.environ.setdefault("NEXUS_SECRET_KEY", "test-only-secret")
    os.environ["NEXUS_SECURE_COOKIES"] = "0"

    from app.main import app as flask_app

    flask_app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
    result = flask_app.test_cli_runner().invoke(args=["db", "upgrade"])
    assert result.exit_code == 0, result.output
    yield flask_app


@pytest.fixture()
def client(app):
    return app.test_client()
