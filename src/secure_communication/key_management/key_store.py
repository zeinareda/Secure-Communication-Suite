"""RSA key generation and password-protected private-key storage."""

import base64
import json
import os
import re
import tempfile
from pathlib import Path

from Crypto.Cipher import AES
from Crypto.Protocol.KDF import scrypt
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes

_DEFAULT_PRIVATE_DIR = Path("keys") / "private"
_SCRYPT_N = 2**14
_SCRYPT_R = 8
_SCRYPT_P = 1
_KEY_LENGTH = 32


def _validate_user_id(user_id: str) -> str:
    if not isinstance(user_id, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", user_id):
        raise ValueError("user_id must be 1-64 characters: letters, digits, '.', '_' or '-'.")
    if user_id in (".", ".."):
        raise ValueError("Invalid user_id.")
    return user_id


def _private_key_path(user_id: str, storage_dir=None) -> Path:
    safe_id = _validate_user_id(user_id)
    directory = Path(storage_dir) if storage_dir is not None else _DEFAULT_PRIVATE_DIR
    return directory / f"{safe_id}.private.json"


def generate_key_pair(user_id: str, password: str, storage_dir=None,
                      key_size: int = 3072) -> bytes:
    """
    Generate an RSA key pair, save the private key encrypted with password,
    and return the public key in PEM format.
    """
    if key_size < 3072 or key_size % 256 != 0:
        raise ValueError("RSA key size must be at least 3072 and a multiple of 256.")
    rsa_key = RSA.generate(key_size)
    private_pem = rsa_key.export_key(format="PEM")
    public_pem = rsa_key.public_key().export_key(format="PEM")
    save_private_key(user_id, private_pem, password, storage_dir=storage_dir)
    return public_pem


def save_private_key(user_id: str, private_key: bytes, password: str,
                     storage_dir=None) -> None:
    """Encrypt and save a PEM private key using Scrypt and AES-256-GCM."""
    _validate_user_id(user_id)
    if not isinstance(password, str) or not password:
        raise ValueError("A non-empty password is required.")
    if not isinstance(private_key, bytes):
        raise TypeError("Private key must be PEM-encoded bytes.")

    try:
        parsed_key = RSA.import_key(private_key)
    except (ValueError, IndexError, TypeError) as exc:
        raise ValueError("Invalid RSA private key.") from exc
    if not parsed_key.has_private():
        raise ValueError("The supplied key does not contain a private key.")

    salt = get_random_bytes(16)
    nonce = get_random_bytes(12)
    derived_key = scrypt(password.encode("utf-8"), salt, _KEY_LENGTH,
                         _SCRYPT_N, _SCRYPT_R, _SCRYPT_P)

    cipher = AES.new(derived_key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(private_key)

    payload = {
        "version": 1,
        "kdf": "scrypt",
        "cipher": "AES-256-GCM",
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "tag": base64.b64encode(tag).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
    }

    path = _private_key_path(user_id, storage_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp_name = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=path.parent,
            delete=False, suffix=".tmp"
        ) as temp_file:
            temp_name = temp_file.name
            json.dump(payload, temp_file)
        os.replace(temp_name, path)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass  # File permission behavior differs across operating systems.
    finally:
        if temp_name and os.path.exists(temp_name):
            os.unlink(temp_name)


def load_private_key(user_id: str, password: str, storage_dir=None) -> bytes:
    """Load and decrypt a previously saved PEM private key."""
    if not isinstance(password, str) or not password:
        raise ValueError("A non-empty password is required.")

    path = _private_key_path(user_id, storage_dir)
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
        if payload.get("version") != 1:
            raise ValueError("Unsupported private-key file version.")

        salt = base64.b64decode(payload["salt"], validate=True)
        nonce = base64.b64decode(payload["nonce"], validate=True)
        tag = base64.b64decode(payload["tag"], validate=True)
        ciphertext = base64.b64decode(payload["ciphertext"], validate=True)

        derived_key = scrypt(password.encode("utf-8"), salt, _KEY_LENGTH,
                             _SCRYPT_N, _SCRYPT_R, _SCRYPT_P)
        cipher = AES.new(derived_key, AES.MODE_GCM, nonce=nonce)
        private_pem = cipher.decrypt_and_verify(ciphertext, tag)
        parsed_key = RSA.import_key(private_pem)
        if not parsed_key.has_private():
            raise ValueError("Stored key does not contain a private key.")
        return private_pem
    except FileNotFoundError:
        raise
    except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
        raise ValueError("Could not load private key: invalid file or incorrect password.") from exc
