"""Tkinter account, key setup, encrypted delivery and navigation checks."""

import hashlib
import ssl
from threading import Event
import time
from dataclasses import replace
from unittest.mock import Mock

import pytest
from Crypto.PublicKey import RSA

tk = pytest.importorskip("tkinter")

from secure_communication.client import cli, profile_keys
from secure_communication.key_management import key_store
from secure_communication.client.gui import SuiteApp
from secure_communication.client.https_client import APIError, HTTPSClient
from secure_communication.crypto import block_cipher, public_key
from secure_communication.messaging.envelope import Envelope


@pytest.fixture(scope="module")
def window():
    try:
        root = tk.Tk()
    except tk.TclError as error:
        pytest.skip(f"Tk display unavailable: {error}")
    try:
        root.geometry("+10000+10000")
        yield root
    finally:
        root.destroy()


@pytest.fixture
def preview(window, tmp_path):
    app = SuiteApp(window, profiles=tmp_path)
    app.factory = Mock(return_value=Mock(spec=HTTPSClient))
    app.factory.return_value.login.return_value = {"token": "demo", "expires_at": time.time() + 1800}
    app.factory.return_value.get_inbox.return_value = []
    window.geometry("800x600")
    window.update_idletasks()
    yield app
    for child in window.winfo_children():
        child.destroy()


def widgets(parent):
    for child in parent.winfo_children():
        yield child
        yield from widgets(child)


def find_button(app, title):
    return next(w for w in widgets(app.panel)
                if isinstance(w, tk.Button) and w["text"] == title)


def wait_for_result(app):
    deadline = time.monotonic() + 60
    while app.busy and time.monotonic() < deadline:
        app.panel.update()
        time.sleep(0.01)
    assert not app.busy


def login(app):
    app.name.set("bob")
    app.password.insert(0, "demo password")
    app.submit.invoke()
    wait_for_result(app)
    assert app.page == "compose"


def test_account_tabs_and_workspace(preview):
    assert preview.page == "account"
    preview.nav["compose"].invoke()
    preview.show("keys")
    assert preview.page == "account"
    preview.tabs[1].invoke()
    preview.name.set("bob")
    for entry in preview.inputs[1:]:
        assert entry["show"]
        entry.insert(0, "demo password")
    preview.submit.invoke()
    assert preview.busy
    preview.submit.invoke()
    wait_for_result(preview)
    client = preview.factory.return_value
    client.register.assert_called_once_with("bob", "demo password")
    assert preview.client is None
    assert not preview.register and preview.password.get() == ""
    assert preview.name.get() == "bob"
    login(preview)
    client.login.assert_called_once_with("bob", "demo password")
    assert preview.client is client
    assert preview.username == "bob"
    preview.recipient.set("alice")
    preview.editor.insert("1.0", "private draft")
    preview.nav["account"].invoke()
    find_button(preview, "Sign out").invoke()
    assert preview.client is None and preview.username is None
    assert not preview.draft and not preview.recipient.get()
    assert preview.nav["compose"]["state"] == "disabled"


@pytest.mark.parametrize("name, password, confirm, expected", [
    ("A!", "a", "a", "lowercase"),
    ("alice", "", "", "Enter an account password"),
    ("alice", "a", "b", "do not match"),
])
def test_invalid_registration(preview, name, password, confirm, expected):
    preview.tabs[1].invoke()
    preview.name.set(name)
    preview.password.insert(0, password)
    preview.inputs[-1].insert(0, confirm)
    preview.submit.invoke()
    assert expected in preview.status["text"]
    preview.factory.assert_not_called()


@pytest.mark.parametrize("error, expected", [
    (APIError(401, "secret"), "Incorrect"),
    (APIError(409, "secret"), "already registered"),
    (FileNotFoundError(), "CA missing"),
    (ssl.SSLCertVerificationError(), "verification failed"),
    (ConnectionRefusedError(), "Cannot connect"),
])
def test_account_failure_allows_retry(preview, error, expected):
    if isinstance(error, APIError) and error.status == 409:
        preview.tabs[1].invoke()
        preview.inputs[-1].insert(0, "secret")
        preview.factory.return_value.register.side_effect = error
    elif isinstance(error, FileNotFoundError):
        preview.factory.side_effect = error
    else:
        preview.factory.return_value.login.side_effect = error
    preview.name.set("bob")
    preview.password.insert(0, "secret")
    preview.submit.invoke()
    wait_for_result(preview)
    assert expected in preview.status["text"]
    assert "secret" not in preview.status["text"]
    assert preview.client is None and preview.password.get() == ""
    assert preview.submit["state"] == "normal"
    assert preview.nav["inbox"]["state"] == "disabled"


def test_draft_survives_navigation(preview):
    login(preview)
    preview.recipient.set("bob")
    preview.editor.insert("1.0", "Hello Bob!\nSecond line")
    preview.nav["keys"].invoke()
    preview.nav["inbox"].invoke()
    wait_for_result(preview)
    find_button(preview, "Compose a message").invoke()
    assert preview.recipient.get() == "bob"
    assert preview.editor.get("1.0", "end-1c") == "Hello Bob!\nSecond line"


@pytest.mark.parametrize("page, action", [
    ("account", "Create account"),
    ("compose", "Encrypt & send"),
    ("inbox", "Refresh"),
    ("keys", "Set up key"),
])
def test_layout_and_disabled_actions(preview, page, action):
    if page == "account":
        preview.tabs[1].invoke()
    else:
        login(preview)
        preview.nav[page].invoke()
    wait_for_result(preview)
    preview.panel.update_idletasks()
    assert preview.page == page
    assert find_button(preview, action)["state"] == "normal"
    for widget in widgets(preview.panel):
        if isinstance(widget, tk.Entry) and page == "keys":
            assert widget["state"] == "normal" and widget["show"]
        if isinstance(widget, (tk.Button, tk.Label)):
            assert widget.winfo_ismapped(), widget["text"]
            assert widget.winfo_height() >= widget.winfo_reqheight(), widget["text"]
            assert widget.winfo_width() >= widget.winfo_reqwidth(), widget["text"]


def submit_key(app, secret="key secret", confirmation=""):
    app.nav["keys"].invoke()
    app.passphrase.insert(0, secret)
    app.confirm.insert(0, confirmation)
    app.key_button.invoke()
    if app.busy:
        assert app.key_button["state"] == "disabled"
        assert not app.passphrase.get() and not app.confirm.get()
    wait_for_result(app)


def test_key_publication_reuses_encrypted_profile(preview):
    login(preview)
    client = preview.client
    client.lookup_public_key.side_effect = APIError(404, "No key")
    client.register_public_key.side_effect = ConnectionError()
    submit_key(preview, confirmation="key secret")
    profile = preview.profiles / "user-bob"
    path = profile / "bob.private.json"
    saved = path.read_bytes()
    assert b"PRIVATE KEY" not in saved and b"key secret" not in saved
    assert "Retry" in preview.status["text"]
    pem = client.register_public_key.call_args.args[0]
    public = RSA.import_key(pem)
    assert not public.has_private() and public.size_in_bits() == 3072
    private = RSA.import_key(profile_keys.load_key("bob", "key secret", profile))
    assert private.public_key() == public
    fingerprint = hashlib.sha256(public.export_key(format="DER")).hexdigest()
    client.register_public_key.side_effect = None
    client.register_public_key.return_value = {"key_id": fingerprint}
    submit_key(preview, "wrong")
    assert "incorrect passphrase" in preview.status["text"]
    assert client.register_public_key.call_count == 1
    submit_key(preview)
    assert preview.fingerprint == fingerprint
    assert "registered and verified" in preview.status["text"]
    client.register_public_key.assert_called_with(pem)
    client.lookup_public_key.assert_called_once_with("bob")
    client.register_public_key.return_value = {"key_id": "incorrect"}
    submit_key(preview)
    assert preview.fingerprint is None and "mismatch" in preview.status["text"]
    client.register_public_key.side_effect = APIError(409, "conflict")
    submit_key(preview)
    assert "different key" in preview.status["text"]
    assert path.read_bytes() == saved


@pytest.mark.parametrize("secret, confirmation, expected", [
    ("", "", "Enter a private-key"),
    ("abc", "other", "do not match"),
    ("abc", "", "Confirm the passphrase"),
])
def test_key_requires_matching_confirmation_for_creation(preview, secret, confirmation, expected):
    login(preview)
    submit_key(preview, secret, confirmation)
    assert expected in preview.status["text"]
    preview.client.register_public_key.assert_not_called()
    assert not (preview.profiles / "user-bob").exists()


def test_setup_does_not_replace_missing_or_damaged_profile(preview):
    login(preview)
    submit_key(preview, confirmation="key secret")
    assert "Restore" in preview.status["text"]
    profile = preview.profiles / "user-bob"
    profile.mkdir()
    path = profile / "bob.private.json"
    path.write_bytes(b"damaged")
    submit_key(preview, confirmation="key secret")
    assert "Invalid key" in preview.status["text"]
    assert path.read_bytes() == b"damaged"
    preview.client.register_public_key.assert_not_called()


def test_setup_expired_session(preview):
    login(preview)
    preview.client.lookup_public_key.side_effect = APIError(401, "expired")
    submit_key(preview, confirmation="key secret")
    assert preview.client is None and preview.page == "account"
    assert "Session expired" in preview.status["text"]


@pytest.fixture(scope="module")
def recipient_key():
    return RSA.generate(3072)


def key_record(key):
    public = key.public_key()
    return {
        "public_key_pem": public.export_key().decode("ascii"),
        "key_id": hashlib.sha256(public.export_key(format="DER")).hexdigest(),
    }


def send(app, recipient, text):
    app.recipient.set(recipient)
    app.editor.insert("1.0", text)
    app.panel.update()
    app.send_button.invoke()
    if app.busy:
        assert app.editor["state"] == app.send_button["state"] == "disabled"
        app.submit_message()  # A duplicate click must not post twice.
    wait_for_result(app)


def test_encrypted_send_round_trip(preview, recipient_key):
    login(preview)
    client = preview.client
    client.lookup_public_key.return_value = key_record(recipient_key)
    client.send_message.return_value = 42
    keys = []
    for text in ("Hello Alice!\nمرحبا 👋\n", "é" * 2048):
        send(preview, " alice ", text)
        assert preview.status["text"] == "Sent message 42 to alice."
        assert preview.editor.get("1.0", "end-1c") == preview.draft == ""
        client.lookup_public_key.assert_called_with("alice")
        envelope = client.send_message.call_args.args[0]
        assert isinstance(envelope, Envelope)
        assert (envelope.header.sender, envelope.header.recipient) == ("bob", "alice")
        assert text.encode() not in envelope.to_json()
        key = public_key.decrypt_key(envelope.wrapped_key, recipient_key.export_key())
        keys.append(key)
        raw = text.encode()
        assert block_cipher.decrypt_payload(key, envelope) == hashlib.sha256(raw).digest() + raw
    assert keys[0] != keys[1]
    assert client.send_message.call_count == 2


@pytest.mark.parametrize("recipient, text", [("A!", "hello"), ("alice", ""), ("alice", "é" * 2049)])
def test_send_validation(preview, recipient, text):
    login(preview)
    send(preview, recipient, text)
    preview.client.lookup_public_key.assert_not_called()
    preview.client.send_message.assert_not_called()
    if len(text) > 2048:
        assert preview.counter["text"].startswith("4,098")
    assert preview.editor.get("1.0", "end-1c") == text


def test_send_rejects_unverified_key(preview, recipient_key):
    login(preview)
    record = key_record(recipient_key)
    record["key_id"] = "0" * 64
    preview.client.lookup_public_key.return_value = record
    send(preview, "alice", "keep this")
    preview.client.send_message.assert_not_called()
    assert "Cannot verify" in preview.status["text"]
    assert preview.draft == "keep this"


@pytest.mark.parametrize("error, expected", [
    (APIError(404, "missing"), "public key missing"),
    (ssl.SSLCertVerificationError(), "Certificate verification failed"),
    (APIError(401, "expired"), "Session expired"),
])
def test_send_lookup_failure(preview, error, expected):
    login(preview)
    client = preview.client
    client.lookup_public_key.side_effect = error
    send(preview, "alice", "private draft")
    client.send_message.assert_not_called()
    assert expected in preview.status["text"]
    if preview.client is None:
        assert expected == "Session expired"
        assert preview.page == "account" and not preview.draft and not preview.recipient.get()
    else:
        assert expected != "Session expired"
        assert preview.draft == "private draft"


@pytest.mark.parametrize("error, expected", [
    (TimeoutError(), "unconfirmed"),
    (APIError(409, "stale"), "key changed"),
    (APIError(403, "forged"), "sender identity"),
])
def test_post_failure_preserves_draft_without_retry(preview, recipient_key, error, expected):
    login(preview)
    preview.client.lookup_public_key.return_value = key_record(recipient_key)
    preview.client.send_message.side_effect = error
    send(preview, "alice", "keep this")
    preview.client.send_message.assert_called_once()
    assert expected in preview.status["text"]
    assert preview.editor.get("1.0", "end-1c") == "keep this"
    assert preview.send_button["state"] == "normal"


@pytest.fixture
def delivery(preview, recipient_key):
    key_store.save_private_key("bob", recipient_key.export_key(), "unlock",
                               storage_dir=preview.profiles / "user-bob")
    return cli._encrypt_for("alice", "bob", key_record(recipient_key),
                            "Hello Bob!\nمرحبا 👋".encode())


def open_inbox(app, items):
    login(app)
    app.client.get_inbox.return_value = items
    app.nav["inbox"].invoke()
    wait_for_result(app)


def unlock_message(app, secret="unlock"):
    app.unlock.insert(0, secret)
    app.decrypt.invoke()
    wait_for_result(app)
    assert not app.unlock.get()
    assert app.body["state"] == "disabled"
    return app.body.get("1.0", "end-1c")


def test_inbox_selection_and_privacy(preview, delivery, recipient_key):
    other = cli._encrypt_for("carol", "bob", key_record(recipient_key), b"Second")
    open_inbox(preview, [(2, delivery), (5, other)])
    assert "#5" in preview.picker.get() and "carol" in preview.picker.get()
    assert preview.unlock["show"] and not preview.body.get("1.0", "end-1c")
    assert unlock_message(preview) == "Second"
    preview.picker.current(1)
    preview.picker.event_generate("<<ComboboxSelected>>")
    preview.panel.update()
    assert not preview.body.get("1.0", "end-1c")
    assert unlock_message(preview, "wrong") == ""
    assert "passphrase" in preview.status["text"]
    assert unlock_message(preview) == "Hello Bob!\nمرحبا 👋"
    preview.hide.invoke()
    assert not preview.body.get("1.0", "end-1c")
    # Initial load plus a fresh authorization check for each decryption attempt.
    assert preview.client.get_inbox.call_count == 4
    preview.client.get_inbox.return_value = []
    preview.refresh.invoke()
    wait_for_result(preview)
    assert not preview.deliveries and not preview.body.winfo_exists()


def test_inbox_missing_key(preview, recipient_key):
    item = cli._encrypt_for("alice", "bob", key_record(recipient_key), b"secret")
    open_inbox(preview, [(1, item)])
    assert unlock_message(preview) == ""
    assert "Private key missing" in preview.status["text"]


@pytest.mark.parametrize("change", ["tag", "sender", "key_id", "digest", "encoding"])
def test_inbox_rejects_unverified_text(preview, delivery, recipient_key, change):
    if change == "tag":
        delivery = replace(delivery, tag=bytes(16))
    elif change == "sender":
        delivery = replace(delivery, header=replace(delivery.header, sender="carol"))
    elif change == "key_id":
        delivery = replace(delivery, header=replace(delivery.header, recipient_key_id="0" * 64))
    else:
        key = public_key.decrypt_key(delivery.wrapped_key, recipient_key.export_key())
        raw = b"untrusted" if change == "digest" else b"\xff"
        digest = bytes(32) if change == "digest" else hashlib.sha256(raw).digest()
        nonce, data, tag = block_cipher.encrypt_payload(
            key, digest + raw, delivery.header.canonical_bytes())
        delivery = replace(delivery, nonce=nonce, ciphertext=data, tag=tag)
    open_inbox(preview, [(1, delivery)])
    assert unlock_message(preview) == ""
    assert "verification failed" in preview.status["text"]


def test_inbox_isolation_and_expiry(preview, delivery):
    wrong = replace(delivery, header=replace(delivery.header, recipient="carol"))
    open_inbox(preview, [(1, wrong)])
    assert not preview.deliveries and "Invalid inbox" in preview.status["text"]
    preview.client.get_inbox.side_effect = APIError(401, "expired")
    preview.refresh.invoke()
    wait_for_result(preview)
    assert preview.client is None and preview.page == "account"
    assert "Session expired" in preview.status["text"]


@pytest.mark.parametrize("session", [
    {}, {"token": "", "expires_at": 123},
    {"token": "demo", "expires_at": float("nan")},
    {"token": "demo", "expires_at": "invalid"},
    {"token": "demo", "expires_at": time.time() - 10},
])
def test_invalid_or_expired_login_cannot_open_workspace(preview, session):
    preview.factory.return_value.login.return_value = session
    preview.name.set("bob")
    preview.password.insert(0, "password")
    preview.submit.invoke()
    wait_for_result(preview)
    assert preview.page == "account" and preview.client is None
    assert not preview.password.get() and preview.submit["state"] == "normal"
    assert preview.nav["compose"]["state"] == "disabled"


def test_idle_expiry_clears_workspace(preview):
    preview.factory.return_value.login.return_value["expires_at"] = time.time() + 1
    login(preview)
    preview.recipient.set("alice")
    preview.editor.insert("1.0", "private")
    preview.fingerprint = "previous"
    deadline = time.monotonic() + 3
    while preview.client and time.monotonic() < deadline:
        preview.panel.update()
        time.sleep(0.02)
    assert preview.page == "account" and preview.username is None
    assert not preview.draft and not preview.recipient.get() and not preview.fingerprint
    assert "Session expired" in preview.status["text"]
    assert preview.expiry_timer is preview.poll_timer is None


def test_cached_delivery_after_restart(preview, delivery):
    open_inbox(preview, [(1, delivery)])
    assert unlock_message(preview)
    preview.client.get_inbox.side_effect = APIError(401, "secret")
    preview.unlock.insert(0, "unlock")
    preview.decrypt.invoke()
    wait_for_result(preview)
    assert preview.page == "account" and preview.client is None
    assert not preview.deliveries and not preview.body.winfo_exists()
    assert "secret" not in preview.status["text"]
    login(preview)
    assert not preview.draft and not preview.deliveries


def test_temporary_inbox_error_then_retry(preview, delivery):
    open_inbox(preview, [(1, delivery)])
    preview.client.get_inbox.side_effect = TimeoutError("secret")
    assert unlock_message(preview) == ""
    assert "connection" in preview.status["text"]
    assert preview.client is not None and preview.decrypt["state"] == "normal"
    preview.client.get_inbox.side_effect = None
    assert unlock_message(preview)
    preview.client.get_inbox.return_value = []
    assert unlock_message(preview) == ""
    assert "Refresh" in preview.status["text"]


def test_late_result_cannot_reopen_previous_session(preview):
    login(preview)
    release = Event()
    done = Event()

    def delayed_read():
        release.wait(5)
        done.set()
        return []

    preview.client.get_inbox.side_effect = delayed_read
    preview.nav["inbox"].invoke()
    assert preview.busy
    preview.expire_session()
    login(preview)
    release.set()
    assert done.wait(2)
    preview.panel.update()
    assert preview.page == "compose" and not preview.busy
    assert not preview.deliveries and preview.poll_timer is None


def test_unexpected_worker_error_recovers_without_exposing_secrets(preview):
    login(preview)
    preview.client.lookup_public_key.side_effect = RuntimeError("private detail")
    send(preview, "alice", "draft")
    assert "private detail" not in preview.status["text"]
    assert preview.draft == "draft" and preview.send_button["state"] == "normal"
    assert preview.client is not None
