"""Unit tests for crypto/block_cipher.py (Member 1)."""

from dataclasses import replace

import pytest
from Crypto.Cipher import AES
from Crypto.Hash import CMAC

from secure_communication.crypto.block_cipher import (
    KEY_LENGTH,
    decrypt_payload,
    encrypt_payload,
    generate_key,
)
from secure_communication.crypto.hashing import digest_message, verify_digest
from secure_communication.messaging.envelope import Envelope, EnvelopeHeader

KEY_ID = "ab" * 32
HEADER = EnvelopeHeader("alice", "bob", KEY_ID)


def make_envelope(key, text, header=HEADER):
    """Build an envelope the same way cli.py does (the RSA part is a dummy)."""
    payload = digest_message(text) + text
    nonce, ciphertext, tag = encrypt_payload(key, payload, header.canonical_bytes())
    return Envelope(header, b"k" * 384, nonce, tag, ciphertext)


def flip_first_byte(data):
    return bytes([data[0] ^ 0x01]) + data[1:]


# ---- key generation -------------------------------------------------------

def test_generate_key_is_32_random_bytes():
    first, second = generate_key(), generate_key()
    assert isinstance(first, bytes) and len(first) == KEY_LENGTH == 32
    assert first != second


# ---- round trips (FR-04) ----------------------------------------------------

def test_round_trip():
    key = generate_key()
    envelope = make_envelope(key, b"Hello Bob")
    payload = decrypt_payload(key, envelope)
    assert payload[:32] == digest_message(b"Hello Bob")
    assert payload[32:] == b"Hello Bob"
    assert verify_digest(payload[32:], payload[:32])


def test_two_consecutive_messages_use_fresh_nonces_and_both_decrypt():
    first_key, second_key = generate_key(), generate_key()
    first = make_envelope(first_key, b"Hello Bob")
    second = make_envelope(second_key, b"Second, different message")
    assert first.nonce != second.nonce
    assert decrypt_payload(first_key, first)[32:] == b"Hello Bob"
    assert decrypt_payload(second_key, second)[32:] == b"Second, different message"


def test_same_key_and_message_still_gives_a_new_nonce_and_ciphertext():
    key = generate_key()
    first = make_envelope(key, b"same text")
    second = make_envelope(key, b"same text")
    assert first.nonce != second.nonce
    assert first.ciphertext != second.ciphertext


def test_ciphertext_does_not_contain_the_plaintext():
    envelope = make_envelope(generate_key(), b"a secret that must not appear")
    assert b"a secret that must not appear" not in envelope.ciphertext


def test_output_sizes_match_the_envelope_format():
    nonce, ciphertext, tag = encrypt_payload(generate_key(), b"x" * 40, b"header")
    assert len(nonce) == 16 and len(tag) == 16 and len(ciphertext) == 40


@pytest.mark.parametrize("text", [
    b"x",                                  # smallest allowed message (1 byte)
    b"y" * 4096,                           # largest allowed message (4,096 bytes)
    "Hi Bob \u2600 \u0645\u0631\u062d\u0628\u0627".encode("utf-8"),  # non-English text
])
def test_round_trip_message_sizes_and_unicode(text):
    key = generate_key()
    payload = decrypt_payload(key, make_envelope(key, text))
    assert payload[32:] == text


# ---- tampering must be rejected (FR-04) --------------------------------------

def test_modified_ciphertext_is_rejected():
    key = generate_key()
    envelope = make_envelope(key, b"Hello Bob")
    bad = replace(envelope, ciphertext=flip_first_byte(envelope.ciphertext))
    with pytest.raises(ValueError):
        decrypt_payload(key, bad)


def test_modified_tag_is_rejected():
    key = generate_key()
    envelope = make_envelope(key, b"Hello Bob")
    bad = replace(envelope, tag=flip_first_byte(envelope.tag))
    with pytest.raises(ValueError):
        decrypt_payload(key, bad)


def test_modified_nonce_is_rejected():
    key = generate_key()
    envelope = make_envelope(key, b"Hello Bob")
    bad = replace(envelope, nonce=flip_first_byte(envelope.nonce))
    with pytest.raises(ValueError):
        decrypt_payload(key, bad)


@pytest.mark.parametrize("changes", [
    {"recipient": "carol"},
    {"sender": "mallory"},
    {"recipient_key_id": "cd" * 32},
])
def test_modified_header_is_rejected(changes):
    key = generate_key()
    envelope = make_envelope(key, b"Hello Bob")
    bad = replace(envelope, header=replace(envelope.header, **changes))
    with pytest.raises(ValueError):
        decrypt_payload(key, bad)


def test_wrong_key_is_rejected():
    envelope = make_envelope(generate_key(), b"Hello Bob")
    with pytest.raises(ValueError):
        decrypt_payload(generate_key(), envelope)


def test_failure_message_does_not_reveal_data():
    key = generate_key()
    envelope = make_envelope(key, b"top secret text")
    bad = replace(envelope, tag=flip_first_byte(envelope.tag))
    with pytest.raises(ValueError) as error:
        decrypt_payload(key, bad)
    assert str(error.value) == "Message authentication failed"
    assert "secret" not in str(error.value)


# ---- the digest check (FR-06) -------------------------------------------------

def test_valid_tag_with_wrong_digest_is_caught_by_the_digest_check():
    """The tag is fine, so decrypt succeeds; the digest check must then fail."""
    key = generate_key()
    text = b"Hello Bob"
    payload = b"\x00" * 32 + text  # wrong digest, but encrypted correctly
    nonce, ciphertext, tag = encrypt_payload(key, payload, HEADER.canonical_bytes())
    recovered = decrypt_payload(key, Envelope(HEADER, b"k" * 384, nonce, tag, ciphertext))
    assert not verify_digest(recovered[32:], recovered[:32])


# ---- bad inputs ----------------------------------------------------------------

@pytest.mark.parametrize("bad_key", [b"", b"short", b"k" * 16, b"k" * 31, b"k" * 33, "k" * 32, None])
def test_encrypt_rejects_bad_keys(bad_key):
    with pytest.raises(ValueError):
        encrypt_payload(bad_key, b"payload", b"header")


def test_decrypt_rejects_bad_key_length():
    envelope = make_envelope(generate_key(), b"Hello Bob")
    with pytest.raises(ValueError):
        decrypt_payload(b"k" * 16, envelope)


@pytest.mark.parametrize("payload,header", [("text", b"h"), (b"p", "text"), (None, b"h"), (b"p", None)])
def test_encrypt_rejects_non_bytes(payload, header):
    with pytest.raises(ValueError):
        encrypt_payload(generate_key(), payload, header)


# ---- independent check that this really is AES-EAX -------------------------------

def _omac(key, tweak, data):
    mac = CMAC.new(key, ciphermod=AES)
    mac.update(bytes(15) + bytes([tweak]) + data)
    return mac.digest()


def test_matches_an_independent_hand_built_eax():
    """Rebuild EAX from plain AES-CTR and AES-CMAC and compare every output byte.

    EAX = CTR encryption + three CMAC values. If this passes, the function is
    standard AES-256-EAX and any other EAX program could decrypt our messages.
    """
    key = generate_key()
    header = HEADER.canonical_bytes()
    payload = digest_message(b"cross check") + b"cross check"
    nonce, ciphertext, tag = encrypt_payload(key, payload, header)

    n = _omac(key, 0, nonce)
    h = _omac(key, 1, header)
    ctr = AES.new(key, AES.MODE_CTR, nonce=b"", initial_value=n)
    expected_ciphertext = ctr.encrypt(payload)
    c = _omac(key, 2, expected_ciphertext)
    expected_tag = bytes(a ^ b ^ d for a, b, d in zip(c, n, h))

    assert ciphertext == expected_ciphertext
    assert tag == expected_tag
