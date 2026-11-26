import subprocess
from pathlib import Path

import pytest
from cryptography.fernet import Fernet

from app.secret_checks import SecretPolicyError, validate_secrets

ROOT = Path(__file__).resolve().parents[1]
PASSWORD = "MxdbF1y8VuFuPmEQyBh_3h2grHT6xQXTYYs6c4SsgRs"


def base_env():
    return {
        "NEXUS_SECRET_KEY": "3f514e024fe27fe95b40946e3cda470ba5f916eb35d87140658b10237a474fdf",
        "NEXUS_TOTP_KEY": Fernet.generate_key().decode(),
        "DATABASE_URL": f"postgresql+psycopg://nexus:{PASSWORD}@db:5432/nexus",
        "RATELIMIT_STORAGE_URI": f"redis://:{PASSWORD}@redis:6379/0",
        "POSTGRES_PASSWORD": PASSWORD,
        "REDIS_PASSWORD": PASSWORD,
    }


def test_valid_secret_set_passes():
    validate_secrets(base_env(), require_named_passwords=True)


@pytest.mark.parametrize(
    ("name", "value", "expected"),
    [
        ("NEXUS_SECRET_KEY", "too-short", "NEXUS_SECRET_KEY must be at least 32 characters"),
        ("NEXUS_SECRET_KEY", "REPLACE_WITH_PERSISTENT_RANDOM_SECRET", "placeholder"),
        ("NEXUS_TOTP_KEY", "not-a-fernet-key", "NEXUS_TOTP_KEY key 1 is not a valid Fernet key"),
        ("DATABASE_URL", "postgresql+psycopg://nexus:short@db:5432/nexus", "DATABASE_URL password must be at least"),
        ("DATABASE_URL", "sqlite:////tmp/nexus.sqlite", "must not use SQLite"),
        ("RATELIMIT_STORAGE_URI", "redis://redis:6379/0", "must include the Redis password"),
        ("RATELIMIT_STORAGE_URI", "memory://", "must not use memory://"),
        ("RATELIMIT_STORAGE_URI", "memcached://cache:11211", "must use Redis"),
        ("REDIS_PASSWORD", "short", "REDIS_PASSWORD must be at least 24 characters"),
        ("POSTGRES_PASSWORD", "bad password with spaces", "URL-safe characters"),
    ],
)
def test_policy_failures_name_the_variable(name, value, expected):
    env = base_env()
    env[name] = value
    with pytest.raises(SecretPolicyError) as excinfo:
        validate_secrets(env, require_named_passwords=True)
    assert expected in str(excinfo.value)


def test_named_passwords_required_for_compose():
    env = base_env()
    del env["POSTGRES_PASSWORD"]
    del env["REDIS_PASSWORD"]
    with pytest.raises(SecretPolicyError) as excinfo:
        validate_secrets(env, require_named_passwords=True)
    message = str(excinfo.value)
    assert "POSTGRES_PASSWORD is required" in message
    assert "REDIS_PASSWORD is required" in message


def test_application_check_does_not_require_named_passwords():
    env = base_env()
    del env["POSTGRES_PASSWORD"]
    del env["REDIS_PASSWORD"]
    validate_secrets(env)


def test_env_file_policy_does_not_require_compose_built_urls():
    env = base_env()
    del env["DATABASE_URL"]
    del env["RATELIMIT_STORAGE_URI"]
    validate_secrets(env, require_named_passwords=True, require_urls=False)


def test_error_never_echoes_the_secret():
    secret = "S" * 31
    env = base_env()
    env["NEXUS_SECRET_KEY"] = secret
    with pytest.raises(SecretPolicyError) as excinfo:
        validate_secrets(env, require_named_passwords=True)
    assert secret not in str(excinfo.value)


def _write_env(path, **overrides):
    values = base_env()
    values.update(overrides)
    path.write_text("".join(f"{key}={value}\n" for key, value in values.items()), encoding="utf-8")
    path.chmod(0o600)
    return path


def test_check_secrets_script_accepts_valid_file(tmp_path):
    env_file = _write_env(tmp_path / ".env")
    result = subprocess.run(
        ["sh", "scripts/check-secrets.sh", str(env_file)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "check-secrets: OK" in result.stdout


def test_check_secrets_script_accepts_env_without_urls(tmp_path):
    env = base_env()
    env.pop("DATABASE_URL")
    env.pop("RATELIMIT_STORAGE_URI")
    path = tmp_path / ".env"
    path.write_text("".join(f"{key}={value}\n" for key, value in env.items()), encoding="utf-8")
    path.chmod(0o600)
    result = subprocess.run(
        ["sh", "scripts/check-secrets.sh", str(path)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "check-secrets: OK" in result.stdout


def test_check_secrets_script_rejects_without_echoing(tmp_path):
    env_file = _write_env(tmp_path / ".env", NEXUS_SECRET_KEY="REPLACE_WITH_PERSISTENT_RANDOM_SECRET")
    result = subprocess.run(
        ["sh", "scripts/check-secrets.sh", str(env_file)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    output = result.stdout + result.stderr
    assert result.returncode == 1
    assert "NEXUS_SECRET_KEY" in output
    assert "REPLACE_WITH_PERSISTENT_RANDOM_SECRET" not in output
