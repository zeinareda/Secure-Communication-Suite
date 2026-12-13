
import hashlib
import hmac


def digest_message(message_bytes: bytes) -> bytes:
    """Calculate the SHA-256 digest of a message."""
    return hashlib.sha256(message_bytes).digest()


def verify_digest(message_bytes: bytes, expected_digest: bytes) -> bool:
    """Verify that a message matches its expected SHA-256 digest."""
    actual_digest = digest_message(message_bytes)

    return hmac.compare_digest(actual_digest, expected_digest)

