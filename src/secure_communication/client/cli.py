"""Interactive secure inbox client. Run with python -m secure_communication.client.cli."""

import argparse
import getpass
from http.client import HTTPException
from pathlib import Path
import re
import secrets
import ssl
import warnings

from .https_client import APIError, HTTPSClient
from ..crypto.hashing import digest_message, verify_digest
from ..messaging.envelope import Envelope, EnvelopeHeader


def _username(prompt):
    name = input(prompt).strip()
    if not re.fullmatch(r"[a-z0-9_]{3,32}", name):
        raise ValueError("Use 3–32 lowercase letters, digits, or underscores for the username.")
    return name


def _secret(prompt):
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        value = getpass.getpass(prompt)
    if not value:
        raise ValueError("Enter a nonempty secret.")
    return value


def _setup_key(client, path):
    from ..key_management.key_store import generate_key_pair, load_private_key, save_private_key

    passphrase = _secret("Private-key passphrase: ")
    if path.exists():
        private_key = load_private_key(path, passphrase)
    else:
        if _secret("Confirm key passphrase: ") != passphrase:
            raise ValueError("Key passphrases differ. Run setup-key again.")
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        private_key, _ = generate_key_pair()
        save_private_key(path, private_key, passphrase)
    public_key = private_key.public_key()
    result = client.register_public_key(public_key.export_key(format="PEM").decode("ascii"))
    if result.get("key_id") != digest_message(public_key.export_key(format="DER")).hex():
        raise ValueError("Published key fingerprint differs from the local key.")


def _encrypt_for(sender, recipient, record, text):
    from ..crypto.block_cipher import encrypt_payload
    from ..crypto.public_key import wrap_key
    from Crypto.PublicKey import RSA

    public_key = RSA.import_key(record["public_key_pem"])
    if public_key.has_private() or public_key.size_in_bits() != 3072:
        raise ValueError("The directory must return a 3072-bit RSA public key.")
    fingerprint = digest_message(public_key.export_key(format="DER")).hex()
    if fingerprint != record["key_id"]:
        raise ValueError("Recipient public-key fingerprint mismatch.")
    header = EnvelopeHeader(sender, recipient, fingerprint)
    key = secrets.token_bytes(32)
    nonce, ciphertext, tag = encrypt_payload(key, digest_message(text) + text, header.canonical_bytes())
    return Envelope(header, wrap_key(public_key, key), nonce, tag, ciphertext)


def _read_inbox(client, account, path):
    items = client.get_inbox()
    if not items:
        print("Inbox is empty.")
        return
    if not path.is_file():
        raise ValueError("Local private key missing. Open the profile containing your registered key.")
    from ..key_management.key_store import load_private_key
    from ..crypto.public_key import unwrap_key
    from ..crypto.block_cipher import decrypt_payload

    private_key = load_private_key(path, _secret("Private-key passphrase: "))
    fingerprint = digest_message(private_key.public_key().export_key(format="DER")).hex()
    for message_id, envelope in items:
        header = envelope.header
        try:
            if header.recipient != account or header.recipient_key_id != fingerprint:
                raise ValueError("Wrong recipient or key")
            key = unwrap_key(private_key, envelope.wrapped_key)
            payload = decrypt_payload(key, envelope)
            text = payload[32:]
            if not 1 <= len(text) <= 4096 or not verify_digest(text, payload[:32]):
                raise ValueError("Invalid message digest or size")
            message = text.decode("utf-8")
        except ValueError:
            print(f"Message {message_id} could not be verified or decoded.")
            continue
        # Keep terminal control characters in received text from acting as commands.
        printable = "".join(c if c.isprintable() else ascii(c)[1:-1] for c in message)
        print(f"[{message_id}] {header.sender}: {printable}")


def run(client: HTTPSClient, profiles: Path) -> None:
    account = None
    commands = "register, login, setup-key, send, inbox, quit"
    print(f"Commands: {commands}")
    while True:
        try:
            command = input(f"{account or 'guest'}> ").strip().lower()
            if command == "quit":
                return
            if command == "register":
                name = _username("New username: ")
                client.register(name, _secret("Account password: "))
                print(f"Registered {name}. Use login to sign in.")
            elif command == "login":
                name = _username("Username: ")
                account = None
                client.login(name, _secret("Account password: "))
                account = name
                print(f"Signed in as {name}.")
            elif command in {"setup-key", "send", "inbox"}:
                if account is None:
                    print("Use login first.")
                    continue
                path = profiles / f"user-{account}" / "private.pem"
                if command == "setup-key":
                    _setup_key(client, path)
                    print("Public key registered.")
                elif command == "inbox":
                    _read_inbox(client, account, path)
                else:
                    recipient = _username("Recipient: ")
                    text = input("Message: ").encode("utf-8")
                    if not 1 <= len(text) <= 4096:
                        raise ValueError("Enter 1–4096 UTF-8 bytes of message text.")
                    record = client.lookup_public_key(recipient)
                    envelope = _encrypt_for(account, recipient, record, text)
                    message_id = client.send_message(envelope)
                    print(f"Sent message {message_id} to {recipient}.")
            else:
                print(f"Commands: {commands}")
        except (EOFError, KeyboardInterrupt):
            print()
            return
        except APIError as error:
            if error.status == 401:
                account = None
                print("Authentication failed. Use login again.")
            elif error.status == 404 and command in {"send", "setup-key"}:
                print("Key lookup or publication unavailable. Check the directory service and recipient key setup.")
            else:
                print(str(error))
        except ImportError as error:
            print(f"Crypto or key-management component unavailable ({error.name}). Check the installed modules.")
        except getpass.GetPassWarning:
            print("Run the CLI in a terminal that supports hidden password entry.")
        except ssl.SSLCertVerificationError:
            print("Certificate verification failed. Check the demo CA and server hostname.")
        except (OSError, HTTPException) as error:
            print(f"Connection or file operation failed: {error}")
        except (ValueError, KeyError) as error:
            print(f"Operation failed: {error}")


def main():
    parser = argparse.ArgumentParser(description="Interactive secure inbox")
    parser.add_argument("--ca", type=Path, default=Path("local/tls/ca.pem"))
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--profiles", type=Path, default=Path("local/profiles"))
    args = parser.parse_args()
    try:
        client = HTTPSClient(args.ca, port=args.port)
    except OSError as error:
        parser.exit(1, f"Cannot load the demo CA. Check --ca: {error}\n")
    run(client, args.profiles)


if __name__ == "__main__":
    main()
