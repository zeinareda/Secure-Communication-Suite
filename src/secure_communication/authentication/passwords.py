
import hashlib
import hmac
import secrets


# Scrypt configuration from Phase 1 design
SCRYPT_N = 2**17
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_MAXMEM = 256 * 1024 * 1024

SALT_LENGTH = 16
KEY_LENGTH = 32


def hash_password(password: str) -> tuple[bytes, bytes]:
    """Generate a random salt and scrypt password verifier."""

    salt = secrets.token_bytes(SALT_LENGTH)

    verifier = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        maxmem=SCRYPT_MAXMEM,
        dklen=KEY_LENGTH
    )

    return salt, verifier


def verify_password(
    password: str,
    salt: bytes,
    expected_verifier: bytes,
    *,
    n: int = SCRYPT_N,
    r: int = SCRYPT_R,
    p: int = SCRYPT_P,
) -> bool:
    """Verify a password against its stored scrypt verifier."""

    actual_verifier = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=n,
        r=r,
        p=p,
        maxmem=SCRYPT_MAXMEM,
        dklen=KEY_LENGTH
    )

    return hmac.compare_digest(actual_verifier, expected_verifier)
