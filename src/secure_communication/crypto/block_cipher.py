"""AES-256-EAX encryption for message payloads (Member 1).

How it fits in the project:
    * The sender makes a fresh random AES key for every message.
    * ``encrypt_payload`` locks the payload with that key. The routing header
      (sender, recipient, key id, version) is "authenticated": it is not
      hidden, but if anyone changes it the message is rejected.
    * ``decrypt_payload`` checks the tag first. Only if the tag is correct does
      it return the original payload.

The payload is built by the caller (cli.py): 32-byte SHA-256 digest + text.
This module does not know or care what is inside the payload.
"""

from typing import TYPE_CHECKING

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

if TYPE_CHECKING:  # Only needed for type hints, so there is no import cycle.
    from secure_communication.messaging.envelope import Envelope

KEY_LENGTH = 32    # AES-256 key, in bytes
NONCE_LENGTH = 16  # EAX nonce, in bytes (matches the envelope format)
TAG_LENGTH = 16    # EAX authentication tag, in bytes (matches the envelope format)


def generate_key() -> bytes:
    """Return a new random 32-byte AES key (raw bytes)."""
    return get_random_bytes(KEY_LENGTH)


def _check_key(key: bytes) -> None:
    if not isinstance(key, bytes) or len(key) != KEY_LENGTH:
        raise ValueError(f"AES key must be exactly {KEY_LENGTH} bytes")


def encrypt_payload(key: bytes, payload: bytes, header: bytes) -> tuple[bytes, bytes, bytes]:
    """Encrypt ``payload`` with AES-256-EAX and bind ``header`` to it.

    ``header`` should be ``envelope_header.canonical_bytes()``.
    Returns ``(nonce, ciphertext, tag)``, in that order.
    A new random nonce is created on every call, so never reuse a returned nonce.
    Raises ValueError for a wrong key length or for inputs that are not bytes.
    """
    _check_key(key)
    if not isinstance(payload, bytes) or not isinstance(header, bytes):
        raise ValueError("payload and header must be bytes")

    # A new cipher object for every message: EAX ciphers must not be reused.
    cipher = AES.new(key, AES.MODE_EAX, nonce=get_random_bytes(NONCE_LENGTH), mac_len=TAG_LENGTH)
    cipher.update(header)  # authenticated, not encrypted
    ciphertext, tag = cipher.encrypt_and_digest(payload)
    return cipher.nonce, ciphertext, tag


def decrypt_payload(key: bytes, envelope: "Envelope") -> bytes:
    """Verify and decrypt an envelope. Returns the original payload bytes.

    The tag is checked over the header and ciphertext BEFORE anything is
    returned. If the key is wrong, or the nonce, ciphertext, tag or header was
    changed, a ValueError is raised and no plaintext is released.
    """
    _check_key(key)
    cipher = AES.new(key, AES.MODE_EAX, nonce=envelope.nonce, mac_len=TAG_LENGTH)
    cipher.update(envelope.header.canonical_bytes())
    try:
        return cipher.decrypt_and_verify(envelope.ciphertext, envelope.tag)
    except ValueError:
        # Same short message for every failure so nothing about the data leaks.
        raise ValueError("Message authentication failed") from None
