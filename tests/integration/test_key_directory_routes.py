from contextlib import closing
from hashlib import sha256

import pytest
from Crypto.PublicKey import RSA
from fastapi.testclient import TestClient

from secure_communication.authentication import sessions
from secure_communication.server import storage
from secure_communication.server.app import create_app


@pytest.fixture(scope="module")
def bob_key():
    return RSA.generate(3072)


@pytest.fixture
def directory(tmp_path):
    path = tmp_path / "directory.db"
    with closing(storage.open_database(path)) as db:
        for name in ("alice", "bob"):
            storage.create_account(db, name, b"s" * 16, b"v" * 32)
    tokens = {name: sessions.issue_session(name)[0] for name in ("alice", "bob")}
    headers = {name: {"Authorization": f"Bearer {token}"} for name, token in tokens.items()}
    try:
        with TestClient(create_app(path)) as client:
            yield client, headers, path
    finally:
        for token in tokens.values():
            sessions.revoke_session(token)


def test_registration_retry_replacement_and_lookup_after_restart(directory, bob_key):
    client, headers, path = directory
    public = bob_key.public_key()
    pem = public.export_key().decode("ascii")
    fingerprint = sha256(public.export_key("DER")).hexdigest()
    for encoding in (pem, pem.replace("\n", "\r\n") + "\r\n"):
        result = client.put("/account/public-key", headers=headers["bob"], json={"public_key_pem": encoding})
        assert result.status_code == 200
        assert result.json() == {"key_id": fingerprint}

    replacement = RSA.generate(3072).public_key().export_key().decode("ascii")
    rejected = client.put("/account/public-key", headers=headers["bob"], json={"public_key_pem": replacement})
    assert rejected.status_code == 409
    with TestClient(create_app(path)) as reopened:
        response = reopened.get("/keys/bob", headers=headers["alice"])
        assert response.status_code == 200
        assert response.json() == {"public_key_pem": pem, "key_id": fingerprint}


def test_directory_binds_owner_to_session(directory, bob_key):
    client, headers, _ = directory
    body = {"public_key_pem": bob_key.public_key().export_key().decode("ascii")}
    assert client.put("/account/public-key", json=body).status_code == 401
    assert client.get("/keys/bob", headers={"Authorization": "Bearer unknown"}).status_code == 401
    response = client.put("/account/public-key", json={**body, "username": "bob"}, headers=headers["alice"])
    assert response.status_code == 400
    assert client.put("/account/public-key", json=body, headers=headers["alice"]).status_code == 200
    assert client.get("/keys/bob", headers=headers["alice"]).status_code == 404
    assert client.get("/keys/alice", headers=headers["bob"]).status_code == 200


def test_invalid_keys_do_not_create_directory_records(directory, bob_key):
    client, headers, path = directory
    for pem in (
        bob_key.export_key().decode("ascii"),
        RSA.generate(1024).public_key().export_key().decode("ascii"),
        "-----BEGIN PUBLIC KEY-----\ninvalid\n-----END PUBLIC KEY-----",
    ):
        response = client.put("/account/public-key", json={"public_key_pem": pem}, headers=headers["bob"])
        assert response.status_code == 400
        assert pem not in response.text
    with closing(storage.open_database(path)) as db:
        assert storage.get_public_key(db, "bob") is None
