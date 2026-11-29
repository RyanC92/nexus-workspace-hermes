"""TOTP seed envelope encryption and recovery-code hashing.

Envelope format: a fresh 32-byte Fernet DEK encrypts the base32 seed, and the
KEK (from NEXUS_TOTP_KEK, never stored in the database) wraps that DEK.
A stolen database dump therefore yields ciphertext only.

Fernet was chosen over hand-rolled AES-GCM because it is authenticated
encryption with a maintained implementation and a single safe constructor.
"""
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.fernet import Fernet

_hasher = PasswordHasher()


def generate_dek() -> bytes:
    """Return a fresh urlsafe-base64 Fernet key for one user's seed."""
    return Fernet.generate_key()


def encrypt_seed(plaintext_seed: str, key: bytes) -> bytes:
    """Encrypt a seed with a Fernet key (a DEK or a KEK)."""
    return Fernet(key).encrypt(plaintext_seed.encode())


def decrypt_seed(token: bytes, key: bytes) -> str:
    """Decrypt a seed (or wrapped DEK) encrypted by encrypt_seed."""
    return Fernet(key).decrypt(token).decode()


def wrap_dek(dek: bytes, kek: bytes) -> bytes:
    """Wrap a per-user DEK with the KEK."""
    return encrypt_seed(dek.decode(), kek)


def unwrap_dek(token: bytes, kek: bytes) -> bytes:
    """Unwrap a per-user DEK previously wrapped with the KEK."""
    return decrypt_seed(token, kek).encode()


def normalize_recovery(code: str) -> str:
    """Normalize a recovery code so spacing, dashes and case do not matter."""
    return ''.join(ch for ch in str(code or '').upper() if ch.isalnum())


def hash_recovery(code: str) -> str:
    """Return an argon2id hash of a recovery code."""
    return _hasher.hash(normalize_recovery(code))


def verify_recovery(code: str, code_hash: str) -> bool:
    """Constant-time verify a recovery code against its argon2 hash."""
    try:
        return _hasher.verify(code_hash, normalize_recovery(code))
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False
