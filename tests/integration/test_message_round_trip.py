"""Exercise the CLI message pipeline with real encrypted key files and wire envelopes."""

from dataclasses import replace
from unittest.mock import Mock

import pytest
from Crypto.PublicKey import RSA

from secure_communication.client import cli
from secure_communication.crypto import block_cipher, public_key
from secure_communication.crypto.hashing import digest_message
from secure_communication.key_management import key_store
from secure_communication.messaging.envelope import Envelope


def test_cli_reads_valid_messages_and_skips_corrupt_ones(monkeypatch, tmp_path, capsys):
    pem = key_store.generate_key_pair("bob", "test-passphrase", storage_dir=tmp_path)
    private_pem = key_store.load_private_key("bob", "test-passphrase", storage_dir=tmp_path)
    fingerprint = digest_message(RSA.import_key(pem).export_key("DER")).hex()
    record = {"public_key_pem": pem.decode("ascii"), "key_id": fingerprint}
    texts = ["x", "☀" + "a" * 4093]
    first, second = [
        Envelope.from_json(cli._encrypt_for("alice", "bob", record, text.encode()).to_json())
        for text in texts
    ]
    key = public_key.decrypt_key(first.wrapped_key, private_pem)
    assert key != public_key.decrypt_key(second.wrapped_key, private_pem)
    with pytest.raises(ValueError):
        public_key.decrypt_key(first.wrapped_key, RSA.generate(3072).export_key())
    assert first.nonce != second.nonce
    hidden = b"message with incorrect digest"
    nonce, ciphertext, tag = block_cipher.encrypt_payload(
        key, bytes(32) + hidden, first.header.canonical_bytes()
    )
    corrupt = [
        replace(first, tag=bytes([first.tag[0] ^ 1]) + first.tag[1:]),
        replace(first, header=replace(first.header, sender="other")),
        replace(first, ciphertext=first.ciphertext[:-1] + bytes([first.ciphertext[-1] ^ 1])),
        replace(first, nonce=nonce, ciphertext=ciphertext, tag=tag),
        replace(first, wrapped_key=second.wrapped_key),
    ]
    client = Mock()
    client.get_inbox.return_value = list(enumerate([first, *corrupt, second], start=1))
    monkeypatch.setattr(cli, "_secret", lambda prompt: "test-passphrase")
    cli._read_inbox(client, "bob", tmp_path)
    lines = capsys.readouterr().out.splitlines()
    assert lines == [
        f"[1] alice: {texts[0]}",
        *(f"Message {i} could not be verified or decoded." for i in range(2, 7)),
        f"[7] alice: {texts[1]}",
    ]
