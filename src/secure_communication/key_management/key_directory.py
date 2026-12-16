"""Filesystem-backed directory for registering and retrieving public keys."""

import os
import re
import tempfile
from pathlib import Path

from Crypto.PublicKey import RSA

_DEFAULT_PUBLIC_DIR = Path("keys") / "public"


def _validate_user_id(user_id: str) -> str:
    if not isinstance(user_id, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", user_id):
        raise ValueError("user_id must be 1-64 characters: letters, digits, '.', '_' or '-'.")
    if user_id in (".", ".."):
        raise ValueError("Invalid user_id.")
    return user_id


def register_public_key(user_id: str, public_key: bytes, directory=None) -> None:
    """Validate and register a user's RSA public key in PEM format."""
    safe_id = _validate_user_id(user_id)
    if not isinstance(public_key, bytes):
        raise TypeError("Public key must be PEM-encoded bytes.")
    try:
        parsed_key = RSA.import_key(public_key)
    except (ValueError, IndexError, TypeError) as exc:
        raise ValueError("Invalid RSA public key.") from exc
    if parsed_key.has_private():
        raise ValueError("Only a public key may be registered.")

    base_dir = Path(directory) if directory is not None else _DEFAULT_PUBLIC_DIR
    base_dir.mkdir(parents=True, exist_ok=True)
    path = base_dir / f"{safe_id}.public.pem"
    temp_name = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb", dir=base_dir, delete=False, suffix=".tmp"
        ) as temp_file:
            temp_name = temp_file.name
            temp_file.write(parsed_key.export_key(format="PEM"))
        os.replace(temp_name, path)
    finally:
        if temp_name and os.path.exists(temp_name):
            os.unlink(temp_name)


def get_public_key(user_id: str, directory=None) -> bytes:
    """Retrieve a registered user's public key as PEM-encoded bytes."""
    safe_id = _validate_user_id(user_id)
    base_dir = Path(directory) if directory is not None else _DEFAULT_PUBLIC_DIR
    path = base_dir / f"{safe_id}.public.pem"
    try:
        key_data = path.read_bytes()
    except FileNotFoundError:
        raise FileNotFoundError(f"No public key is registered for user '{safe_id}'.")
    try:
        parsed_key = RSA.import_key(key_data)
    except (ValueError, IndexError, TypeError) as exc:
        raise ValueError("Stored public key is invalid.") from exc
    if parsed_key.has_private():
        raise ValueError("Directory entry must contain a public key only.")
    return parsed_key.export_key(format="PEM")
