"""RSA-OAEP helpers for wrapping and unwrapping AES session keys."""

from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA

_VALID_AES_KEY_LENGTHS = (16, 24, 32)


def _import_rsa_key(key_data: bytes) -> RSA.RsaKey:
    if not isinstance(key_data, bytes):
        raise TypeError("RSA key must be provided as PEM-encoded bytes.")
    try:
        return RSA.import_key(key_data)
    except (ValueError, IndexError, TypeError) as exc:
        raise ValueError("Invalid RSA key.") from exc


def encrypt_key(aes_key: bytes, public_key: bytes) -> bytes:
    """Encrypt a 16-, 24-, or 32-byte AES key with an RSA public key."""
    if not isinstance(aes_key, bytes):
        raise TypeError("AES key must be bytes.")
    if len(aes_key) not in _VALID_AES_KEY_LENGTHS:
        raise ValueError("AES key must be 16, 24, or 32 bytes long.")

    rsa_key = _import_rsa_key(public_key)
    cipher = PKCS1_OAEP.new(rsa_key.public_key(), hashAlgo=SHA256)
    return cipher.encrypt(aes_key)


def decrypt_key(encrypted_key: bytes, private_key: bytes) -> bytes:
    """Decrypt an RSA-OAEP-wrapped AES key with the matching private key."""
    if not isinstance(encrypted_key, bytes):
        raise TypeError("Encrypted key must be bytes.")

    rsa_key = _import_rsa_key(private_key)
    if not rsa_key.has_private():
        raise ValueError("A private RSA key is required for decryption.")

    cipher = PKCS1_OAEP.new(rsa_key, hashAlgo=SHA256)
    try:
        aes_key = cipher.decrypt(encrypted_key)
    except ValueError as exc:
        raise ValueError("Could not decrypt the AES key.") from exc

    if len(aes_key) not in _VALID_AES_KEY_LENGTHS:
        raise ValueError("Decrypted data is not a valid AES key.")
    return aes_key
