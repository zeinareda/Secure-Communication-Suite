"""SQLite persistence for accounts, registered public keys, and encrypted inboxes."""

import sqlite3
from pathlib import Path

from secure_communication.authentication import passwords
from secure_communication.crypto.hashing import digest_message
from secure_communication.messaging.envelope import Envelope


def open_database(path: str | Path) -> sqlite3.Connection:
    """Open or initialize a database. Each worker owns and closes its connection."""
    db = sqlite3.connect(path)
    try:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        db.executescript("""
            BEGIN;
            CREATE TABLE IF NOT EXISTS accounts (
                username TEXT PRIMARY KEY NOT NULL
                    CHECK (length(username) BETWEEN 3 AND 32 AND instr(username, char(0)) = 0
                           AND username NOT GLOB '*[^a-z0-9_]*'),
                salt BLOB NOT NULL CHECK (typeof(salt) = 'blob' AND length(salt) = 16),
                verifier BLOB NOT NULL CHECK (typeof(verifier) = 'blob' AND length(verifier) = 32),
                scrypt_n INTEGER NOT NULL,
                scrypt_r INTEGER NOT NULL,
                scrypt_p INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS public_keys (
                username TEXT PRIMARY KEY NOT NULL REFERENCES accounts(username),
                key_id TEXT NOT NULL,
                public_key_der BLOB NOT NULL CHECK (length(public_key_der) > 0),
                UNIQUE (username, key_id)
            );
            CREATE TABLE IF NOT EXISTS messages (
                message_id INTEGER PRIMARY KEY,
                sender TEXT NOT NULL REFERENCES accounts(username),
                recipient TEXT NOT NULL,
                recipient_key_id TEXT NOT NULL,
                envelope BLOB NOT NULL,
                FOREIGN KEY (recipient, recipient_key_id) REFERENCES public_keys(username, key_id)
            );
            CREATE INDEX IF NOT EXISTS inbox_by_recipient ON messages(recipient, message_id);
            COMMIT;
        """)
    except sqlite3.Error:
        db.close()
        raise
    return db


def create_account(db: sqlite3.Connection, username: str, salt: bytes, verifier: bytes) -> None:
    """Store the output of hash_password. Duplicate usernames raise sqlite3.IntegrityError."""
    with db:
        db.execute(
            """INSERT INTO accounts (username, salt, verifier, scrypt_n, scrypt_r, scrypt_p)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (username, salt, verifier, passwords.SCRYPT_N, passwords.SCRYPT_R, passwords.SCRYPT_P),
        )


def get_account(db: sqlite3.Connection, username: str) -> sqlite3.Row | None:
    return db.execute(
        "SELECT username, salt, verifier, scrypt_n, scrypt_r, scrypt_p FROM accounts WHERE username = ?",
        (username,),
    ).fetchone()


def register_public_key(db: sqlite3.Connection, username: str, public_key_der: bytes) -> str:
    """Register a validated RSA public key in DER SubjectPublicKeyInfo form."""
    key_id = digest_message(public_key_der).hex()
    with db:
        inserted = db.execute(
            """INSERT INTO public_keys (username, key_id, public_key_der) VALUES (?, ?, ?)
               ON CONFLICT(username) DO NOTHING""",
            (username, key_id, public_key_der),
        )
        if inserted.rowcount == 0 and get_public_key(db, username)["key_id"] != key_id:
            raise ValueError("Account already has a different public key")
    return key_id


def get_public_key(db: sqlite3.Connection, username: str) -> sqlite3.Row | None:
    return db.execute(
        "SELECT key_id, public_key_der FROM public_keys WHERE username = ?", (username,)
    ).fetchone()


def save_message(db: sqlite3.Connection, envelope: Envelope) -> int:
    """Store a validated envelope after the caller has authenticated its sender."""
    header = envelope.header
    with db:
        cursor = db.execute(
            """INSERT INTO messages (sender, recipient, recipient_key_id, envelope)
               VALUES (?, ?, ?, ?)""",
            (header.sender, header.recipient, header.recipient_key_id, envelope.to_json()),
        )
        return cursor.lastrowid


def list_inbox(db: sqlite3.Connection, recipient: str) -> list[tuple[int, Envelope]]:
    """Read envelopes in delivery order for the recipient supplied by the session layer."""
    rows = db.execute(
        "SELECT message_id, envelope FROM messages WHERE recipient = ? ORDER BY message_id",
        (recipient,),
    )
    return [(row["message_id"], Envelope.from_json(row["envelope"])) for row in rows]
