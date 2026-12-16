"""Exercise the transport across a live TLS socket on loopback."""

import base64
import json
import logging
import multiprocessing
import socket
import sqlite3
import ssl
import threading
import time
from contextlib import closing, contextmanager

import pytest
from Crypto.PublicKey import RSA

from secure_communication.client import cli
from secure_communication.client.https_client import APIError, HTTPSClient
from secure_communication.crypto import block_cipher, public_key
from secure_communication.crypto.hashing import digest_message
from secure_communication.key_management import key_store
from secure_communication.messaging.envelope import Envelope, EnvelopeHeader
from secure_communication.server.__main__ import create_https_server
from secure_communication.server.demo_tls import create_demo_certificates


@pytest.fixture(scope="module")
def live_server(tmp_path_factory):
    root = tmp_path_factory.mktemp("https")
    tls = root / "tls"
    database = root / "inbox.db"
    create_demo_certificates(tls)
    with _running_server(database, tls) as port:
        yield tls / "ca.pem", port, database


@contextmanager
def _running_server(database, tls):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        server = create_https_server(database, tls, port)
        worker = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        worker.start()
        try:
            deadline = time.monotonic() + 10
            while not server.started:
                if not worker.is_alive() or time.monotonic() >= deadline:
                    pytest.fail("Local HTTPS service failed to start")
                time.sleep(0.01)
            yield port
        finally:
            server.should_exit = True
            worker.join(timeout=10)
            assert not worker.is_alive()


def _serve_until_stopped(database, tls, control):
    with control, _running_server(database, tls) as port:
        control.send(port)
        control.recv()


@contextmanager
def _server_process(database, tls):
    # Each startup must get a fresh in-memory session store, even on Unix.
    context = multiprocessing.get_context("spawn")
    parent, child = context.Pipe()
    with parent, child:
        process = context.Process(target=_serve_until_stopped, args=(database, tls, child))
        process.start()
        child.close()
        try:
            assert parent.poll(30), "Timed out starting the HTTPS process"
            port = parent.recv()
            try:
                yield port
            finally:
                parent.send("stop")
                process.join(timeout=15)
            assert process.exitcode == 0, "HTTPS process failed to stop cleanly"
        finally:
            if process.is_alive():
                process.terminate()
                process.join(timeout=5)
            process.close()


def test_encrypted_inbox_isolation_and_recovery_after_restart(tmp_path, monkeypatch, capsys):
    tls = tmp_path / "tls"
    database = tmp_path / "inbox.db"
    profile = tmp_path / "profiles" / "user-bob"
    create_demo_certificates(tls)
    ca = tls / "ca.pem"
    monkeypatch.setattr(cli, "_secret", lambda prompt: "bob-key-passphrase")
    text = "Hello Bob, your message survived! ☀"

    with _server_process(database, tls) as port:
        alice, bob, carol = (HTTPSClient(ca, port=port) for _ in range(3))
        for client, name in ((alice, "alice"), (bob, "bob"), (carol, "carol")):
            client.register(name, f"{name}-password")
            client.login(name, f"{name}-password")
        cli._setup_key(bob, "bob", profile)
        record = alice.lookup_public_key("bob")
        envelope = cli._encrypt_for("alice", "bob", record, text.encode())

        with pytest.raises(APIError) as impersonation:
            carol.send_message(envelope)
        assert impersonation.value.status == 403

        # Send raw bytes because Envelope validates fields before serialization.
        wire = json.loads(envelope.to_json())
        malformed = {
            "missing tag": {k: v for k, v in wire.items() if k != "tag"},
            "invalid Base64": {**wire, "nonce": "!" * 24},
            "unsupported version": {**wire, "version": 2},
            "short tag": {**wire, "tag": "AA=="},
        }
        for case, fields in malformed.items():
            with pytest.raises(APIError) as rejected:
                alice._request("POST", "/messages", json.dumps(fields).encode(), protected=True)
            assert rejected.value.status == 400, case
        with closing(sqlite3.connect(database)) as db:
            assert db.execute("SELECT COUNT(*) FROM messages").fetchone() == (0,)

        message_id = alice.send_message(envelope)
        assert bob.get_inbox() == [(message_id, envelope)]
        assert alice.get_inbox() == []
        assert carol.get_inbox() == []
        assert carol._request("GET", "/inbox?recipient=bob", protected=True) == {"items": []}
        cli._read_inbox(bob, "bob", profile)
        expected = f"[{message_id}] alice: {text}"
        assert expected in capsys.readouterr().out.splitlines()

    with _server_process(database, tls) as port:
        resumed = HTTPSClient(ca, port=port)
        resumed._token = bob._token
        with pytest.raises(APIError) as stale:
            resumed.get_inbox()
        assert stale.value.status == 401
        resumed.login("bob", "bob-password")
        assert resumed.lookup_public_key("bob") == record
        assert resumed.get_inbox() == [(message_id, envelope)]
        cli._read_inbox(resumed, "bob", profile)
        assert expected in capsys.readouterr().out.splitlines()


def test_trusted_delivery_and_api_errors(live_server):
    ca, port, _ = live_server
    alice = HTTPSClient(ca, port=port)
    bob = HTTPSClient(ca, port=port)
    with pytest.raises(APIError) as unauthorized:
        alice.get_inbox()
    assert unauthorized.value.status == 401

    with pytest.raises(APIError) as invalid:
        alice.register("A!", "test")
    assert invalid.value.status == 400
    for client, name in ((alice, "alice"), (bob, "bob")):
        assert client.register(name, "test") == {"username": name}
        client.login(name, "test")
    with pytest.raises(APIError) as duplicate:
        alice.register("alice", "test")
    assert duplicate.value.status == 409

    public_pem = RSA.generate(3072).public_key().export_key().decode("ascii")
    key_id = bob.register_public_key(public_pem)["key_id"]
    assert alice.lookup_public_key("bob") == {"public_key_pem": public_pem, "key_id": key_id}

    def envelope(recipient, fingerprint):
        return Envelope(EnvelopeHeader("alice", recipient, fingerprint), b"k" * 384,
                        b"n" * 16, b"t" * 16, b"c" * 33)

    message = envelope("bob", key_id)
    with pytest.raises(APIError) as mismatch:
        bob.send_message(message)
    assert mismatch.value.status == 403
    with pytest.raises(APIError) as missing:
        alice.send_message(envelope("unknown", key_id))
    assert missing.value.status == 404
    with pytest.raises(APIError) as stale:
        alice.send_message(envelope("bob", "0" * 64))
    assert stale.value.status == 409

    message_id = alice.send_message(message)
    assert bob.get_inbox() == [(message_id, message)]
    assert alice.get_inbox() == []


def test_encrypted_delivery_storage_and_logs(live_server, tmp_path, caplog, monkeypatch, capsys):
    ca, port, database = live_server
    # Route Uvicorn's real access/error records to pytest's root log capture.
    for name in ("uvicorn", "uvicorn.access"):
        monkeypatch.setattr(logging.getLogger(name), "propagate", True)
    caplog.set_level(logging.INFO)
    alice, bob = HTTPSClient(ca, port=port), HTTPSClient(ca, port=port)
    password = "storage-audit-password-marker"
    tokens = []
    for client, name in ((alice, "audit_alice"), (bob, "audit_bob")):
        client.register(name, password)
        tokens.append(client.login(name, password)["token"].encode())
    passphrase = "key-passphrase-storage-audit-marker"
    monkeypatch.setattr(cli, "_secret", lambda prompt: passphrase)
    cli._setup_key(bob, "audit_bob", tmp_path)
    private_pem = key_store.load_private_key("audit_bob", passphrase, storage_dir=tmp_path)
    record = alice.lookup_public_key("audit_bob")
    text = b"plaintext-storage-audit-marker"
    envelope = cli._encrypt_for("audit_alice", "audit_bob", record, text)
    message_id = alice.send_message(envelope)
    assert bob.get_inbox() == [(message_id, envelope)]
    cli._read_inbox(bob, "audit_bob", tmp_path)
    assert f"[{message_id}] audit_alice: {text.decode()}" in capsys.readouterr().out
    aes_key = public_key.decrypt_key(envelope.wrapped_key, private_pem)
    assert block_cipher.decrypt_payload(aes_key, envelope) == digest_message(text) + text

    with closing(sqlite3.connect(database)) as db:
        row = db.execute("SELECT sender, recipient, envelope FROM messages WHERE message_id = ?",
                         (message_id,)).fetchone()
        assert row == ("audit_alice", "audit_bob", envelope.to_json())
        assert db.execute(
            "SELECT length(salt), length(verifier), scrypt_n, scrypt_r, scrypt_p FROM accounts WHERE username = ?",
            ("audit_bob",),
        ).fetchone() == (16, 32, 2**17, 8, 1)
        sql_dump = "\n".join(db.iterdump()).encode()
    logs = caplog.text.encode()
    database_bytes = database.read_bytes()
    assert b"POST /messages HTTP" in logs and b"GET /inbox HTTP" in logs
    private_der = RSA.import_key(private_pem).export_key("DER")
    for secret in (password.encode(), passphrase.encode(), text, aes_key, private_pem, private_der, *tokens):
        for representation in (secret, base64.b64encode(secret), secret.hex().upper().encode()):
            assert representation not in logs
            assert representation not in sql_dump
            assert representation not in database_bytes


def test_untrusted_server_ca_is_rejected(live_server, tmp_path):
    _, port, _ = live_server
    other_tls = tmp_path / "other-ca"
    create_demo_certificates(other_tls)
    with pytest.raises(ssl.SSLCertVerificationError) as rejected:
        HTTPSClient(other_tls / "ca.pem", port=port).get_inbox()
    assert rejected.value.verify_code != 0


def test_wrong_hostname_is_rejected_with_trusted_ca(live_server):
    ca, port, _ = live_server
    # Both names reach the same server. Its certificate covers only DNS:localhost.
    with pytest.raises(ssl.SSLCertVerificationError) as rejected:
        HTTPSClient(ca, host="127.0.0.1", port=port).get_inbox()
    assert "mismatch" in rejected.value.verify_message.lower()
