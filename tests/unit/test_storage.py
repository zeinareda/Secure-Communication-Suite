from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import hashlib
import sqlite3
from threading import Barrier

import pytest

from secure_communication.authentication import passwords
from secure_communication.messaging.envelope import Envelope, EnvelopeHeader
from secure_communication.server import storage


@pytest.fixture
def db(tmp_path):
    with closing(storage.open_database(tmp_path / "inbox.db")) as connection:
        yield connection


def add_account(db, username):
    storage.create_account(db, username, b"s" * 16, b"v" * 32)


def message(sender, recipient, key_id):
    return Envelope(EnvelopeHeader(sender, recipient, key_id), b"k" * 384,
                    b"n" * 16, b"t" * 16, b"c" * 64)


def test_accounts_store_verifiers_and_reject_duplicates(db):
    salt, verifier = passwords.hash_password("demo-password")
    storage.create_account(db, "alice", salt, verifier)
    with pytest.raises(sqlite3.IntegrityError):
        add_account(db, "alice")
    row = storage.get_account(db, "alice")
    assert dict(row) == {
        "username": "alice", "salt": salt, "verifier": verifier,
        "scrypt_n": passwords.SCRYPT_N, "scrypt_r": passwords.SCRYPT_R,
        "scrypt_p": passwords.SCRYPT_P,
    }
    assert passwords.verify_password("demo-password", row["salt"], row["verifier"])
    assert storage.get_account(db, "missing") is None


def test_key_registration_belongs_to_one_account(db):
    key = b"public key fixture"
    with pytest.raises(sqlite3.IntegrityError):
        storage.register_public_key(db, "bob", key)
    assert storage.get_public_key(db, "bob") is None
    add_account(db, "bob")
    fingerprint = storage.register_public_key(db, "bob", key)
    assert fingerprint == hashlib.sha256(key).hexdigest()
    assert storage.register_public_key(db, "bob", key) == fingerprint
    with pytest.raises(ValueError, match="different public key"):
        storage.register_public_key(db, "bob", b"other public key")
    assert dict(storage.get_public_key(db, "bob")) == {"public_key_der": key, "key_id": fingerprint}


def test_messages_are_recipient_filtered_and_survive_reopening(tmp_path):
    path = tmp_path / "inbox.db"
    with closing(storage.open_database(path)) as db:
        for name in ("alice", "bob", "carol"):
            add_account(db, name)
        bob_key = storage.register_public_key(db, "bob", b"bob public key")
        carol_key = storage.register_public_key(db, "carol", b"carol public key")
        first = message("alice", "bob", bob_key)
        other = message("bob", "carol", carol_key)
        last = message("carol", "bob", bob_key)
        first_id = storage.save_message(db, first)
        other_id = storage.save_message(db, other)
        last_id = storage.save_message(db, last)
    with closing(storage.open_database(path)) as db:
        assert storage.get_account(db, "alice")["verifier"] == b"v" * 32
        assert storage.get_public_key(db, "bob")["key_id"] == bob_key
        assert first_id < other_id < last_id
        assert storage.list_inbox(db, "bob") == [(first_id, first), (last_id, last)]
        assert storage.list_inbox(db, "carol") == [(other_id, other)]
        assert storage.list_inbox(db, "alice") == []
        assert storage.list_inbox(db, "bob' OR 1=1 --") == []


def test_invalid_delivery_rolls_back_and_connection_remains_usable(db):
    for name in ("alice", "bob", "carol"):
        add_account(db, name)
    key_id = storage.register_public_key(db, "bob", b"bob public key")
    for invalid in (message("missing", "bob", key_id), message("alice", "bob", "0" * 64),
                    message("alice", "carol", key_id)):
        with pytest.raises(sqlite3.IntegrityError):
            storage.save_message(db, invalid)
    assert storage.list_inbox(db, "carol") == []
    valid = message("alice", "bob", key_id)
    message_id = storage.save_message(db, valid)
    assert storage.list_inbox(db, "bob") == [(message_id, valid)]


def test_concurrent_key_publication_preserves_the_first_key(tmp_path):
    path = tmp_path / "inbox.db"
    with closing(storage.open_database(path)) as db:
        add_account(db, "bob")
    ready = Barrier(2)

    def publish(key):
        with closing(storage.open_database(path)) as db:
            ready.wait(timeout=5)
            try:
                storage.register_public_key(db, "bob", key)
            except ValueError:
                return None
            return key

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(publish, (b"first public key", b"second public key")))
    assert results.count(None) == 1
    winner = next(key for key in results if key is not None)
    with closing(storage.open_database(path)) as db:
        assert storage.get_public_key(db, "bob")["public_key_der"] == winner
