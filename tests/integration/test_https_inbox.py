"""Exercise the transport across a live TLS socket on loopback."""

import socket
import ssl
import threading
import time

import pytest
from Crypto.PublicKey import RSA

from secure_communication.client.https_client import APIError, HTTPSClient
from secure_communication.messaging.envelope import Envelope, EnvelopeHeader
from secure_communication.server.__main__ import create_https_server
from secure_communication.server.demo_tls import create_demo_certificates


@pytest.fixture(scope="module")
def live_server(tmp_path_factory):
    root = tmp_path_factory.mktemp("https")
    tls = root / "tls"
    database = root / "inbox.db"
    create_demo_certificates(tls)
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
            yield tls / "ca.pem", port, database
        finally:
            server.should_exit = True
            worker.join(timeout=10)
            assert not worker.is_alive()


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
