"""Adapt the shared key store to the CLI's per-account profiles."""

import base64
import json
import ntpath
import os
from pathlib import Path
import re
from tempfile import TemporaryDirectory

from ..key_management import key_store


def _key_path(account: str, profile: Path) -> Path:
    if not re.fullmatch(r"[a-z0-9_]{3,32}", account):
        raise ValueError("Invalid profile username.")
    filename = f"{account}.private.json"
    if ntpath.isreserved(filename):
        # Keep the original CLI filenames without opening a Windows device.
        if os.name != "nt" and (profile / filename).is_file():
            return profile / filename
        filename = "~" + filename
    return profile / filename


def create_key(account: str, passphrase: str, profile: Path) -> bytes:
    """Install a complete encrypted key only if no other setup got there first."""
    target = _key_path(account, profile)
    profile.mkdir(parents=True, exist_ok=True, mode=0o700)
    # The shared generator replaces its output. Give it an isolated directory
    # on the same filesystem so the final install can be atomic.
    with TemporaryDirectory(dir=profile) as staging:
        public_pem = key_store.generate_key_pair("key", passphrase, storage_dir=staging)
        generated = Path(staging) / "key.private.json"
        if os.name == "nt":
            os.rename(generated, target)  # Windows refuses an existing destination.
        else:
            os.link(generated, target)
    return public_pem


def load_key(account: str, passphrase: str, profile: Path) -> bytes:
    """Validate the profile file before asking the shared store to decrypt it."""
    path = _key_path(account, profile)
    data = path.read_bytes()
    try:
        payload = json.loads(data)
        if (not isinstance(payload, dict)
                or type(payload.get("version")) is not int or payload["version"] != 1
                or payload.get("kdf") != "scrypt" or payload.get("cipher") != "AES-256-GCM"):
            raise ValueError("Unsupported key format.")
        for field, size in (("salt", 16), ("nonce", 12), ("tag", 16)):
            if len(base64.b64decode(payload[field], validate=True)) != size:
                raise ValueError("Invalid key field.")
        if not payload["ciphertext"]:
            raise ValueError("Missing ciphertext.")

        if path.name.startswith("~"):
            # The store accepts neither '~' in a user ID nor a custom filename.
            # Give it only the encrypted bytes under a safe temporary name.
            with TemporaryDirectory(dir=profile) as staging:
                (Path(staging) / "key.private.json").write_bytes(data)
                return key_store.load_private_key("key", passphrase, storage_dir=staging)
        return key_store.load_private_key(account, passphrase, storage_dir=profile)
    except (KeyError, TypeError, ValueError, IndexError, RecursionError, AttributeError) as exc:
        raise ValueError("Could not load private key: invalid file or incorrect password.") from exc
