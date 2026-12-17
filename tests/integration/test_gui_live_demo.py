"""Run the Alice, Bob and Carol demo through real Tk controls and localhost HTTPS."""

from contextlib import contextmanager
import multiprocessing
import re
import socket
import threading
import time

import pytest

tk = pytest.importorskip("tkinter")

from secure_communication.client.gui import SuiteApp
from secure_communication.server.__main__ import create_https_server
from secure_communication.server.demo_tls import create_demo_certificates


def _serve(port, database, tls, control):
    """Use a separate process so restarting discards the actual session store."""
    with control, socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        # Windows associates a listener with its first event loop. Rebind a fresh
        # socket on restart, keeping the original port and all three clients.
        if not hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", port))
        server = create_https_server(database, tls, listener.getsockname()[1])
        thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()
        try:
            while not server.started:
                if not thread.is_alive():
                    raise RuntimeError("HTTPS server failed to start")
                time.sleep(0.01)
            control.send(listener.getsockname()[1])
            control.recv()
        finally:
            server.should_exit = True
            thread.join(timeout=10)
            assert not thread.is_alive()


@contextmanager
def _server(database, tls, port=0):
    ctx = multiprocessing.get_context("spawn")
    parent, child = ctx.Pipe()
    with parent, child:
        process = ctx.Process(target=_serve, args=(port, database, tls, child))
        process.start()
        child.close()
        try:
            assert parent.poll(30), "HTTPS startup timed out"
            bound_port = parent.recv()
            try:
                yield bound_port
            finally:
                parent.send("stop")
                process.join(timeout=15)
            assert process.exitcode == 0
        finally:
            if process.is_alive():
                process.terminate()
                process.join(timeout=5)
            process.close()


@pytest.fixture
def windows():
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        pytest.skip(f"Tk display unavailable: {exc}")
    root.withdraw()
    errors = []
    # Tk normally prints callback exceptions and keeps running.
    root.report_callback_exception = lambda kind, error, tb: errors.append(error)
    try:
        yield root
        if errors:
            raise errors[0]
    finally:
        root.destroy()


def _click(app, button):
    assert button["state"] == "normal"
    button.invoke()
    deadline = time.monotonic() + 60
    while app.busy and time.monotonic() < deadline:
        app.panel.update()
        time.sleep(0.01)
    assert not app.busy, f"Timed out on {app.page}: {app.status['text']}"
    app.panel.update()


def _login(app, username, password, *, register=True):
    if register:
        _click(app, app.tabs[1])
        app.user_entry.insert(0, username)
        for entry in app.inputs[1:]:
            entry.insert(0, password)
        _click(app, app.submit)
        assert "Account created" in app.status["text"]
    app.user_entry.delete(0, "end")
    app.user_entry.insert(0, username)
    app.password.insert(0, password)
    _click(app, app.submit)
    assert app.username == username and app.page == "compose", app.status["text"]


def _decrypt(app, passphrase):
    app.unlock.insert(0, passphrase)
    _click(app, app.decrypt)
    assert not app.unlock.get()
    return app.body.get("1.0", "end-1c")


def _labels(parent):
    for widget in parent.winfo_children():
        if isinstance(widget, tk.Label):
            yield widget["text"]
        yield from _labels(widget)


def test_gui_live_demo(windows, tmp_path):
    tls = tmp_path / "tls"
    database = tmp_path / "inbox.db"
    profiles = tmp_path / "profiles"
    create_demo_certificates(tls)
    message = "Hello Bob!"
    passphrase = "Bob's local key passphrase"

    def new_client():
        window = tk.Toplevel(windows)
        window.geometry("+10000+10000")
        return SuiteApp(window, ca=tls / "ca.pem", port=port, profiles=profiles)

    with _server(database, tls) as port:
        bob, alice, carol = new_client(), new_client(), new_client()
        _login(bob, "bob", "bob-password")
        _click(bob, bob.nav["keys"])
        bob.passphrase.insert(0, passphrase)
        bob.confirm.insert(0, passphrase)
        _click(bob, bob.key_button)
        assert "registered and verified" in bob.status["text"]
        key_path = profiles / "user-bob" / "bob.private.json"
        saved_key = key_path.read_bytes()
        _click(bob, bob.nav["inbox"])
        assert "Inbox is empty." in _labels(bob.mail)

        _login(alice, "alice", "alice-password")
        alice.recipient_entry.insert(0, "bob")
        alice.editor.insert("1.0", message)
        _click(alice, alice.send_button)
        receipt = re.fullmatch(r"Sent message ([1-9][0-9]*) to bob\.", alice.status["text"])
        assert receipt, alice.status["text"]
        message_id = int(receipt[1])

        _click(bob, bob.refresh)
        assert len(bob.deliveries) == 1
        mid, envelope = bob.deliveries[0]
        assert mid == message_id
        assert envelope.header.recipient == "bob"
        assert envelope.header.recipient_key_id == bob.fingerprint
        assert message.encode() not in envelope.to_json()
        assert bob.picker.get().split() == [f"#{message_id}", "·", "From", "alice"]
        assert bob.body.get("1.0", "end-1c") == ""
        assert _decrypt(bob, "wrong passphrase") == ""
        assert "Cannot unlock" in bob.status["text"]
        assert _decrypt(bob, passphrase) == message
        assert "integrity verified" in bob.status["text"]

        _login(carol, "carol", "carol-password")
        _click(carol, carol.nav["inbox"])
        assert not carol.deliveries
        assert "Inbox is empty." in _labels(carol.mail)

    with _server(database, tls, port):
        # Keep Bob's original window and token, then retry without resending.
        _click(bob, bob.refresh)
        assert "Session expired" in bob.status["text"]
        assert bob.page == "account" and bob.client is None
        assert not bob.deliveries and not bob.body.winfo_exists()
        assert bob.nav["inbox"]["state"] == "disabled"

        _login(bob, "bob", "bob-password", register=False)
        _click(bob, bob.nav["inbox"])
        assert bob.deliveries == [(message_id, envelope)]
        assert _decrypt(bob, passphrase) == message
        assert key_path.read_bytes() == saved_key
