from secure_communication.authentication import sessions
from secure_communication.authentication.sessions import (
    issue_session,
    require_session,
    revoke_session,
    InvalidSessionError
)
from secure_communication.authentication.passwords import (
    hash_password,
    verify_password
)


def test_hash_password():
    password = "MyPassword123"

    salt, verifier = hash_password(password)

    assert len(salt) == 16
    assert len(verifier) == 32


def test_same_password_generates_different_salts():
    password = "MyPassword123"

    salt1, verifier1 = hash_password(password)
    salt2, verifier2 = hash_password(password)

    assert salt1 != salt2
    assert verifier1 != verifier2


def test_verify_correct_password():
    password = "MyPassword123"

    salt, verifier = hash_password(password)

    assert verify_password(password, salt, verifier) is True


def test_verify_incorrect_password():
    password = "MyPassword123"

    salt, verifier = hash_password(password)

    assert verify_password("WrongPassword", salt, verifier) is False



def test_issue_session():
    token, expires_at = issue_session("alice")

    assert isinstance(token, str)
    assert len(token) > 0
    assert expires_at > sessions.time.time()


def test_require_valid_session():
    token, expires_at = issue_session("alice")

    account = require_session(token)

    assert account == "alice"


def test_reject_invalid_session():
    import pytest

    with pytest.raises(InvalidSessionError):
        require_session("invalid-token")


def test_reject_missing_session():
    import pytest

    with pytest.raises(InvalidSessionError):
        require_session("")


def test_expired_session(monkeypatch):
    import pytest

    current_time = [1000]

    monkeypatch.setattr(
        sessions.time,
        "time",
        lambda: current_time[0]
    )

    token, expires_at = issue_session("alice")

    current_time[0] = expires_at + 1

    with pytest.raises(InvalidSessionError):
        require_session(token)


def test_revoke_session():
    import pytest

    token, expires_at = issue_session("alice")

    revoke_session(token)

    with pytest.raises(InvalidSessionError):
        require_session(token)

