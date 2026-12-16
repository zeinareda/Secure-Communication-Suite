import json
from unittest.mock import Mock, call

import pytest
from Crypto.PublicKey import RSA

from secure_communication.client import cli
from secure_communication.client.https_client import APIError, HTTPSClient
from secure_communication.crypto import block_cipher, public_key
from secure_communication.crypto.hashing import digest_message
from secure_communication.key_management import key_store
from secure_communication.messaging.envelope import EnvelopeHeader


def interact(monkeypatch, client, profiles, commands, secrets):
    prompts = []
    answers = iter(commands + ["quit"])
    hidden = iter(secrets)
    monkeypatch.setattr("builtins.input", lambda prompt: next(answers))

    def secret(prompt):
        prompts.append(prompt)
        return next(hidden)

    monkeypatch.setattr(cli.getpass, "getpass", secret)
    cli.run(client, profiles)
    assert list(hidden) == []
    return prompts


@pytest.fixture(scope="module")
def rsa_key():
    return RSA.generate(3072)


def test_cli_workflow_with_sample_responses(tmp_path, monkeypatch, capsys, rsa_key):
    client = Mock(spec=HTTPSClient)
    pem = rsa_key.public_key().export_key().decode("ascii")
    fingerprint = digest_message(rsa_key.public_key().export_key(format="DER")).hex()
    client.register_public_key.return_value = {"key_id": fingerprint}
    client.lookup_public_key.return_value = {"public_key_pem": pem, "key_id": fingerprint}
    client.send_message.return_value = 17
    bob_file = tmp_path / "user-bob/private.pem"
    generate = Mock(return_value=(rsa_key, rsa_key.public_key()))
    save = Mock(side_effect=lambda path, key, secret: path.write_bytes(b"test fixture"))
    load = Mock(return_value=rsa_key)
    monkeypatch.setattr(key_store, "generate_key_pair", generate, raising=False)
    monkeypatch.setattr(key_store, "save_private_key", save, raising=False)
    monkeypatch.setattr(key_store, "load_private_key", load, raising=False)
    encrypt = Mock(return_value=(b"n" * 16, b"c" * 40, b"t" * 16))
    wrap = Mock(return_value=b"k" * 384)
    monkeypatch.setattr(block_cipher, "encrypt_payload", encrypt, raising=False)
    monkeypatch.setattr(public_key, "wrap_key", wrap, raising=False)
    monkeypatch.setattr(public_key, "unwrap_key", Mock(return_value=b"a" * 32), raising=False)
    text = "Hi Bob ☀".encode()
    decrypt = Mock(side_effect=[b"0" * 32 + b"corrupt plaintext", digest_message(text) + text])
    monkeypatch.setattr(block_cipher, "decrypt_payload", decrypt, raising=False)

    def inbox():
        sent, = client.send_message.call_args.args
        return [(16, sent), (17, sent)]

    client.get_inbox.side_effect = inbox
    prompts = interact(monkeypatch, client, tmp_path, [
        "register", "alice", "login", "bob", "setup-key", "setup-key",
        "login", "alice", "send", "bob", text.decode(), "login", "bob", "inbox",
    ], ["account-secret", "bob-password", "key-secret", "key-secret", "key-secret",
        "account-secret", "bob-password", "key-secret"])
    assert len(prompts) == 8
    client.register.assert_called_once_with("alice", "account-secret")
    client.lookup_public_key.assert_called_once_with("bob")
    generate.assert_called_once()
    save.assert_called_once_with(bob_file, rsa_key, "key-secret")
    assert load.call_args_list == [call(bob_file, "key-secret")] * 2
    assert client.register_public_key.call_args_list == [call(pem)] * 2
    key, payload, header = encrypt.call_args.args
    sent, = client.send_message.call_args.args
    assert len(key) == 32 and wrap.call_args.args[1] == key
    assert payload == digest_message(text) + text
    assert header == sent.header.canonical_bytes()
    assert sent.header == EnvelopeHeader("alice", "bob", fingerprint)
    output = capsys.readouterr().out
    assert "Sent message 17 to bob" in output and "[17] alice: Hi Bob ☀" in output
    assert "Message 16 could not be verified" in output
    assert all(s not in output for s in ("corrupt plaintext", "account-secret", "key-secret", "bob-password"))


def test_profiles_follow_login_and_expiry(monkeypatch, tmp_path, capsys):
    client = Mock(spec=HTTPSClient)
    client.get_inbox.side_effect = APIError(401, "Invalid session")
    setup = Mock()
    monkeypatch.setattr(cli, "_setup_key", setup)
    interact(monkeypatch, client, tmp_path, [
        "send", "login", "alice", "setup-key", "login", "bob", "setup-key", "inbox", "setup-key",
    ], ["first", "second"])
    assert setup.call_args_list == [
        call(client, tmp_path / "user-alice/private.pem"), call(client, tmp_path / "user-bob/private.pem"),
    ]
    assert "Use login again" in capsys.readouterr().out


def test_input_boundaries_and_empty_inbox(monkeypatch, tmp_path, capsys):
    client = Mock(spec=HTTPSClient)
    client.get_inbox.return_value = []
    interact(monkeypatch, client, tmp_path, [
        "login", "../bob", "login", "alice", "send", "bob", "", "send", "bob", "é" * 2049, "inbox",
    ], ["pw"])
    client.login.assert_called_once_with("alice", "pw")
    client.lookup_public_key.assert_not_called()
    assert "Inbox is empty" in capsys.readouterr().out


def test_key_fingerprint_failure_prevents_submission(monkeypatch, tmp_path, capsys, rsa_key):
    client = Mock(spec=HTTPSClient)
    client.lookup_public_key.return_value = {
        "public_key_pem": rsa_key.public_key().export_key().decode(), "key_id": "0" * 64,
    }
    monkeypatch.setattr(block_cipher, "encrypt_payload", Mock(), raising=False)
    monkeypatch.setattr(public_key, "wrap_key", Mock(), raising=False)
    interact(monkeypatch, client, tmp_path, ["login", "alice", "send", "bob", "hello"], ["pw"])
    client.send_message.assert_not_called()
    assert "fingerprint mismatch" in capsys.readouterr().out


def test_directory_client_uses_authenticated_routes(monkeypatch):
    request = Mock()
    monkeypatch.setattr(HTTPSClient, "_request", request)
    client = object.__new__(HTTPSClient)
    client.register_public_key("example public key")
    method, path, body = request.call_args.args
    assert (method, path) == ("PUT", "/account/public-key")
    assert json.loads(body) == {"public_key_pem": "example public key"}
    assert request.call_args.kwargs == {"protected": True}
    client.lookup_public_key("bob")
    request.assert_called_with("GET", "/keys/bob", protected=True)
