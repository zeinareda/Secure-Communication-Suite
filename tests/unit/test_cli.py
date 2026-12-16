import json
from dataclasses import replace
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


def test_cli_workflow_with_real_key_store_and_crypto(tmp_path, monkeypatch, capsys):
    client = Mock(spec=HTTPSClient)
    record = {}

    def publish(pem):
        public = RSA.import_key(pem)
        assert not public.has_private()
        record.update(public_key_pem=pem, key_id=digest_message(public.export_key("DER")).hex())
        return {"key_id": record["key_id"]}

    client.register_public_key.side_effect = publish
    client.lookup_public_key.return_value = record
    client.send_message.return_value = 17
    text = "Hi Bob ☀".encode()

    def inbox():
        sent, = client.send_message.call_args.args
        bad_tag = bytes([sent.tag[0] ^ 1]) + sent.tag[1:]
        return [(16, replace(sent, tag=bad_tag)), (17, sent)]

    client.get_inbox.side_effect = inbox
    prompts = interact(monkeypatch, client, tmp_path, [
        "register", "alice", "login", "bob", "setup-key", "setup-key",
        "login", "alice", "send", "bob", text.decode(), "login", "bob", "inbox",
    ], ["account-secret", "bob-password", "key-secret", "key-secret", "key-secret",
        "account-secret", "bob-password", "key-secret"])
    assert len(prompts) == 8
    client.register.assert_called_once_with("alice", "account-secret")
    client.lookup_public_key.assert_called_once_with("bob")
    assert client.register_public_key.call_args_list == [call(record["public_key_pem"])] * 2
    private_pem = key_store.load_private_key("bob", "key-secret", storage_dir=tmp_path / "user-bob")
    sent, = client.send_message.call_args.args
    key = public_key.decrypt_key(sent.wrapped_key, private_pem)
    assert len(key) == 32
    assert block_cipher.decrypt_payload(key, sent) == digest_message(text) + text
    assert sent.header == EnvelopeHeader("alice", "bob", record["key_id"])
    output = capsys.readouterr().out
    assert "Sent message 17 to bob" in output and "[17] alice: Hi Bob ☀" in output
    assert "Message 16 could not be verified" in output
    assert output.count(text.decode()) == 1
    assert all(s not in output for s in ("account-secret", "key-secret", "bob-password"))


def test_setup_retry_preserves_key_after_failed_publication_and_wrong_passphrase(
    monkeypatch, tmp_path, capsys
):
    client = Mock(spec=HTTPSClient)
    path = tmp_path / "user-bob" / "bob.private.json"

    def offline(pem):
        assert path.is_file()
        raise ConnectionError("Service unavailable")

    client.register_public_key.side_effect = offline
    interact(monkeypatch, client, tmp_path, ["login", "bob", "setup-key"], ["pw", "secret", "secret"])
    original = path.read_bytes()
    assert b"PRIVATE KEY" not in original
    pem, = client.register_public_key.call_args.args
    fingerprint = digest_message(RSA.import_key(pem).export_key("DER")).hex()
    client.register_public_key.side_effect = None
    client.register_public_key.return_value = {"key_id": fingerprint}
    interact(monkeypatch, client, tmp_path, ["login", "bob", "setup-key", "setup-key"],
             ["pw", "incorrect", "secret"])
    assert path.read_bytes() == original
    assert client.register_public_key.call_args_list == [call(pem), call(pem)]
    output = capsys.readouterr().out
    assert "Service unavailable" in output
    assert "incorrect password" in output
    assert "Public key registered" in output


def test_profiles_follow_login_and_expiry(monkeypatch, tmp_path, capsys):
    client = Mock(spec=HTTPSClient)
    client.get_inbox.side_effect = APIError(401, "Invalid session")
    setup = Mock()
    monkeypatch.setattr(cli, "_setup_key", setup)
    interact(monkeypatch, client, tmp_path, [
        "send", "login", "alice", "setup-key", "login", "bob", "setup-key", "inbox", "setup-key",
    ], ["first", "second"])
    assert setup.call_args_list == [
        call(client, "alice", tmp_path / "user-alice"), call(client, "bob", tmp_path / "user-bob"),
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


def test_key_fingerprint_failure_prevents_submission(monkeypatch, tmp_path, capsys):
    client = Mock(spec=HTTPSClient)
    pem = key_store.generate_key_pair("bob", "test", storage_dir=tmp_path)
    client.lookup_public_key.return_value = {
        "public_key_pem": pem.decode("ascii"), "key_id": "0" * 64,
    }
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


@pytest.mark.parametrize("contents", [
    "[]", "null", "false", "42", '"string"', "{", "{}", "[" * 2000 + "]" * 2000,
], ids=["list", "null", "boolean", "number", "string", "truncated", "missing-fields", "nested"])
def test_malformed_key_file_keeps_cli_running(tmp_path, monkeypatch, capsys, contents):
    profile = tmp_path / "user-bob"
    profile.mkdir()
    path = profile / "bob.private.json"
    path.write_text(contents, encoding="utf-8")
    client = Mock(spec=HTTPSClient)
    client.get_inbox.side_effect = [[(1, Mock())], []]

    interact(monkeypatch, client, tmp_path,
             ["login", "bob", "setup-key", "inbox", "inbox"],
             ["account-password", "key-secret", "key-secret"])

    output = capsys.readouterr().out
    assert output.count("Could not load private key") == 2
    assert "Inbox is empty." in output
    assert path.read_text(encoding="utf-8") == contents
    client.register_public_key.assert_not_called()


def test_reserved_username_can_reopen_key_and_read_inbox(tmp_path, monkeypatch, capsys, subtests):
    client = Mock(spec=HTTPSClient)
    record = {}

    def publish(pem):
        fingerprint = digest_message(RSA.import_key(pem).export_key("DER")).hex()
        record.update(public_key_pem=pem, key_id=fingerprint)
        return {"key_id": fingerprint}

    client.register_public_key.side_effect = publish
    for name in ("con", "aux", "nul", "prn", "com1", "com9", "lpt9"):
        with subtests.test(account=name):
            interact(monkeypatch, client, tmp_path, ["login", name, "setup-key"], ["pw", "key", "key"])
            path = tmp_path / f"user-{name}" / f"~{name}.private.json"
            original = path.read_bytes()
            envelope = cli._encrypt_for("alice", name, record, b"Hello!")
            client.get_inbox.return_value = [(1, envelope)]
            interact(monkeypatch, client, tmp_path, ["login", name, "inbox"], ["pw", "key"])
            assert "[1] alice: Hello!" in capsys.readouterr().out
            assert path.read_bytes() == original
            assert list(path.parent.iterdir()) == [path]


def test_setup_preserves_key_created_during_confirmation(tmp_path, monkeypatch, capsys):
    client = Mock(spec=HTTPSClient)
    profile = tmp_path / "user-bob"
    path = profile / "bob.private.json"
    other_key = RSA.generate(2048).export_key()

    def answer(prompt):
        if prompt == "Confirm key passphrase: ":
            key_store.save_private_key("bob", other_key, "other-passphrase", storage_dir=profile)
        return "new-passphrase"

    monkeypatch.setattr(cli, "_secret", answer)
    commands = iter(["login", "bob", "setup-key", "quit"])
    monkeypatch.setattr("builtins.input", lambda prompt: next(commands))
    cli.run(client, tmp_path)

    assert "Another client created this key" in capsys.readouterr().out
    client.register_public_key.assert_not_called()
    assert key_store.load_private_key("bob", "other-passphrase", storage_dir=profile) == other_key
    assert list(profile.iterdir()) == [path]


def test_cli_rejects_invalid_key_metadata(tmp_path, monkeypatch, capsys, subtests):
    client = Mock(spec=HTTPSClient)
    profile = tmp_path / "user-bob"
    path = profile / "bob.private.json"
    key_store.save_private_key("bob", RSA.generate(2048).export_key(), "test", storage_dir=profile)
    original = json.loads(path.read_text(encoding="utf-8"))
    for field, value in (("version", True), ("cipher", "unknown"), ("kdf", "unknown"),
                         ("salt", "AA=="), ("nonce", None), ("tag", "???"), ("ciphertext", "")):
        with subtests.test(field=field):
            damaged = json.dumps({**original, field: value})
            path.write_text(damaged, encoding="utf-8")
            interact(monkeypatch, client, tmp_path, ["login", "bob", "setup-key"], ["pw", "test"])
            assert "Could not load private key" in capsys.readouterr().out
            assert path.read_text(encoding="utf-8") == damaged
            client.register_public_key.assert_not_called()
