
from secure_communication.crypto.hashing import (
    digest_message,
    verify_digest
)


def test_digest_message():
    message = b"abc"

    result = digest_message(message)

    assert result.hex() == (
        "ba7816bf8f01cfea414140de5dae2223"
        "b00361a396177a9cb410ff61f20015ad"
    )


def test_digest_is_32_bytes():
    message = b"Hello"

    result = digest_message(message)

    assert len(result) == 32


def test_verify_correct_digest():
    message = b"Hello"
    expected_digest = digest_message(message)

    assert verify_digest(message, expected_digest) is True


def test_verify_modified_message():
    message = b"Hello"
    expected_digest = digest_message(message)

    modified_message = b"Hello!"

    assert verify_digest(modified_message, expected_digest) is False


def test_verify_wrong_digest():
    message = b"Hello"
    wrong_digest = b"\x00" * 32

    assert verify_digest(message, wrong_digest) is False
