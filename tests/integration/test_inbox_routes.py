import json
from contextlib import closing
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from secure_communication.authentication import sessions
from secure_communication.messaging.envelope import Envelope, EnvelopeHeader
from secure_communication.server import storage
from secure_communication.server.app import create_app


@pytest.fixture
def directory(tmp_path):
    with closing(storage.open_database(tmp_path / "inbox.db")) as db:
        for name in ("alice", "bob", "carol"):
            storage.create_account(db, name, b"s" * 16, b"v" * 32)
        return {
            name: storage.register_public_key(db, name, name.encode())
            for name in ("bob", "carol")
        }


@pytest.fixture
def client(tmp_path):
    with TestClient(create_app(tmp_path / "inbox.db"), base_url="https://localhost") as client:
        yield client


@pytest.fixture
def auth():
    tokens = {name: sessions.issue_session(name)[0] for name in ("alice", "bob", "carol")}
    try:
        yield {name: {"Authorization": f"Bearer {token}"} for name, token in tokens.items()}
    finally:
        for token in tokens.values():
            sessions.revoke_session(token)


def wire_message(recipient, key_id, ciphertext=b"x" * 33):
    envelope = Envelope(
        header=EnvelopeHeader("alice", recipient, key_id),
        wrapped_key=b"k" * 384, nonce=b"n" * 16, tag=b"t" * 16, ciphertext=ciphertext,
    )
    return json.loads(envelope.to_json())


def test_delivery_returns_only_the_session_owners_messages(client, directory, auth):
    expected = {"bob": [], "carol": []}
    for recipient, ciphertext in (("bob", b"a" * 33), ("carol", b"b" * 34), ("bob", b"c" * 35)):
        envelope = wire_message(recipient, directory[recipient], ciphertext)
        sent = client.post("/messages", json=envelope, headers=auth["alice"])
        assert sent.status_code == 201
        message_id = sent.json()["message_id"]
        assert isinstance(message_id, int)
        expected[recipient].append({"message_id": message_id, "envelope": envelope})

    for recipient, items in expected.items():
        response = client.get("/inbox", headers=auth[recipient])
        assert response.status_code == 200
        assert response.json() == {"items": items}
    response = client.get("/inbox?recipient=bob", headers=auth["alice"])
    assert response.status_code == 200
    assert response.json() == {"items": []}


@pytest.mark.parametrize("changes,status", [
    ({"sender": "carol"}, 403),
    ({"recipient": "alice"}, 404),  # Existing account without a key
    ({"recipient": "unknown"}, 404),
    ({"recipient_key_id": "0" * 64}, 409),
    ({"version": 0}, 400),
    ({"nonce": "not-base64"}, 400),
])
def test_rejected_delivery_creates_no_row(client, directory, auth, tmp_path, changes, status):
    envelope = wire_message("bob", directory["bob"])
    response = client.post("/messages", json={**envelope, **changes}, headers=auth["alice"])
    assert response.status_code == status
    with closing(storage.open_database(tmp_path / "inbox.db")) as db:
        assert db.execute("SELECT COUNT(*) FROM messages").fetchone()[0] == 0


def test_duplicate_json_fields_are_rejected_before_storage(client, directory, auth):
    envelope = wire_message("bob", directory["bob"])
    body = '{"sender":"carol",' + json.dumps(envelope)[1:]
    response = client.post("/messages", content=body,
                           headers={**auth["alice"], "Content-Type": "application/json"})
    assert response.status_code == 400
    assert client.get("/inbox", headers=auth["bob"]).json() == {"items": []}


@pytest.mark.parametrize("state", ["missing", "invalid", "expired"])
def test_both_routes_require_a_valid_session(client, directory, monkeypatch, state):
    headers = {}
    if state == "invalid":
        headers["Authorization"] = "Bearer unknown"
    elif state == "expired":
        token, expiry = sessions.issue_session("alice")
        headers["Authorization"] = f"Bearer {token}"
        monkeypatch.setattr(sessions, "time", SimpleNamespace(time=lambda: expiry))
    envelope = wire_message("bob", directory["bob"])
    for response in (client.post("/messages", headers=headers, json=envelope),
                     client.get("/inbox", headers=headers)):
        assert response.status_code == 401
        assert response.headers["WWW-Authenticate"] == "Bearer"
