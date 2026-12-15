import hashlib
from contextlib import closing
from types import SimpleNamespace

import pytest
from fastapi import Depends
from fastapi.testclient import TestClient

from secure_communication.authentication import passwords, sessions
from secure_communication.server import storage
from secure_communication.server.app import authenticated_account, create_app


ALICE = {"username": "alice", "password": "test password"}


@pytest.fixture
def client(tmp_path):
    app = create_app(tmp_path / "accounts.db")

    @app.get("/test/protected")
    def protected(username: str = Depends(authenticated_account)):
        return {"username": username}

    with TestClient(app, base_url="https://localhost") as client:
        yield client


def test_registration_persists_and_duplicate_preserves_password(client, tmp_path):
    created = client.post("/accounts", json=ALICE)
    assert created.status_code == 201
    assert created.json() == {"username": "alice"}
    assert client.post("/accounts", json={**ALICE, "password": "replacement"}).status_code == 409

    path = tmp_path / "accounts.db"
    with closing(storage.open_database(path)) as db:
        account = storage.get_account(db, "alice")
        assert passwords.verify_password(ALICE["password"], account["salt"], account["verifier"])
    with TestClient(create_app(path), base_url="https://localhost") as reopened:
        assert reopened.post("/sessions", json=ALICE).status_code == 200


def test_login_issues_usable_expiring_token(client, monkeypatch):
    assert client.post("/accounts", json=ALICE).status_code == 201
    login = client.post("/sessions", json=ALICE)
    assert login.status_code == 200
    assert login.headers["Cache-Control"] == "no-store"
    token = login.json()["token"]
    expires_at = login.json()["expires_at"]
    headers = {"Authorization": f"Bearer {token}"}
    protected = client.get("/test/protected", headers=headers)
    assert protected.status_code == 200
    assert protected.json() == {"username": "alice"}

    monkeypatch.setattr(sessions, "time", SimpleNamespace(time=lambda: expires_at))
    assert client.get("/test/protected", headers=headers).status_code == 401


def test_failed_login_returns_same_error_for_wrong_password_and_unknown_account(client):
    client.post("/accounts", json=ALICE)
    wrong = client.post("/sessions", json={**ALICE, "password": "wrong"})
    unknown = client.post("/sessions", json={**ALICE, "username": "unknown"})
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json() == {"detail": "Invalid username or password"}


def test_login_uses_stored_scrypt_parameters(client, tmp_path):
    salt = b"s" * 16
    verifier = hashlib.scrypt(b"test password", salt=salt, n=2**14, r=8, p=1, dklen=32)
    with closing(storage.open_database(tmp_path / "accounts.db")) as db, db:
        storage.create_account(db, "alice", salt, verifier)
        db.execute("UPDATE accounts SET scrypt_n = ? WHERE username = ?", (2**14, "alice"))
    assert client.post("/sessions", json=ALICE).status_code == 200


@pytest.mark.parametrize("header", [None, "Basic abc", "Bearer", "Bearer unknown"])
def test_protected_request_requires_valid_bearer_token(client, header):
    headers = {"Authorization": header} if header else {}
    response = client.get("/test/protected", headers=headers)
    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"


@pytest.mark.parametrize("route", ["/accounts", "/sessions"])
@pytest.mark.parametrize("body", [
    {"password": "secret-marker"},
    {"username": "Bad!", "password": "secret-marker"},
    {"username": "alice", "password": ""},
    {"username": "alice", "password": 123},
    {"username": "alice", "password": "secret-marker", "unknown": True},
])
def test_invalid_credentials_body_is_rejected_without_echoing_input(client, route, body):
    response = client.post(route, json=body)
    assert response.status_code == 400
    assert response.json() == {"detail": "Invalid request"}
    assert "secret-marker" not in response.text
