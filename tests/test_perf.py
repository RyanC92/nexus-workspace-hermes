"""Coarse performance guards for the Day 1 release candidate.

These are smoke thresholds, not benchmarks: they catch a regression that makes
login hashing or liveness pathologically slow, without depending on hardware.
"""
import time

from argon2 import PasswordHasher


def test_argon2_hash_and_verify_under_three_seconds():
    hasher = PasswordHasher()
    start = time.perf_counter()
    digest = hasher.hash("performance-baseline-password")
    hash_seconds = time.perf_counter() - start
    assert digest
    assert hash_seconds < 3.0, f"argon2 hash took {hash_seconds:.2f}s"

    start = time.perf_counter()
    assert hasher.verify(digest, "performance-baseline-password")
    verify_seconds = time.perf_counter() - start
    assert verify_seconds < 3.0, f"argon2 verify took {verify_seconds:.2f}s"


def test_healthz_average_under_one_second(client):
    assert client.get("/healthz").status_code == 200  # warm up
    requests = 20
    start = time.perf_counter()
    for _ in range(requests):
        response = client.get("/healthz")
        assert response.status_code == 200
    average = (time.perf_counter() - start) / requests
    assert average < 1.0, f"healthz averaged {average:.3f}s"
