import base64
import json
from dataclasses import replace

import pytest

from secure_communication.messaging.envelope import Envelope, EnvelopeHeader


KEY_ID = "ab" * 32


@pytest.fixture
def envelope():
    return Envelope(
        header=EnvelopeHeader("alice", "bob", KEY_ID),
        wrapped_key=bytes(range(128)) * 3,
        nonce=b"n" * 16,
        tag=b"t" * 16,
        ciphertext=b"\xff" * 33,
    )


def test_wire_format_and_canonical_header(envelope):
    expected_header = (
        b'{"recipient":"bob","recipient_key_id":"' + KEY_ID.encode("ascii")
        + b'","sender":"alice","version":1}'
    )
    assert envelope.header.canonical_bytes() == expected_header
    wire = {
        "version": 1,
        "sender": "alice",
        "recipient": "bob",
        "recipient_key_id": KEY_ID,
        "wrapped_key": base64.b64encode(envelope.wrapped_key).decode("ascii"),
        "nonce": base64.b64encode(envelope.nonce).decode("ascii"),
        "tag": base64.b64encode(envelope.tag).decode("ascii"),
        "ciphertext": base64.b64encode(envelope.ciphertext).decode("ascii"),
    }
    assert json.loads(envelope.to_json()) == wire
    # A different wire field order and whitespace must yield the same EAX header.
    received = Envelope.from_json(json.dumps(wire, indent=2, sort_keys=True))
    assert received == envelope
    assert received.header.canonical_bytes() == expected_header


@pytest.mark.parametrize("length", [33, 4128])
def test_round_trip_at_size_limits(envelope, length):
    header = EnvelopeHeader("a_1", "z" * 32, KEY_ID)
    message = replace(envelope, header=header, ciphertext=b"x" * length)
    assert Envelope.from_json(message.to_json()) == message


@pytest.mark.parametrize("field,value", [
    ("version", 2), ("version", True), ("version", 1.0), ("version", "1"),
    ("sender", "ab"), ("sender", "AlicE"), ("sender", "alíce"),
    ("recipient", "x" * 33), ("recipient", "bob\n"), ("recipient", None),
    ("recipient_key_id", KEY_ID.upper()), ("recipient_key_id", "g" * 64),
    ("recipient_key_id", "a" * 63), ("recipient_key_id", 0),
])
def test_invalid_header_fields(envelope, field, value):
    wire = json.loads(envelope.to_json())
    wire[field] = value
    with pytest.raises(ValueError):
        Envelope.from_json(json.dumps(wire))
    with pytest.raises(ValueError):
        replace(envelope.header, **{field: value})


@pytest.mark.parametrize("field,size", [
    ("wrapped_key", 383), ("wrapped_key", 385),
    ("nonce", 15), ("nonce", 17), ("tag", 15), ("tag", 17),
    ("ciphertext", 32), ("ciphertext", 4129),
])
def test_invalid_binary_lengths(envelope, field, size):
    wire = json.loads(envelope.to_json())
    value = bytes(size)
    wire[field] = base64.b64encode(value).decode("ascii")
    with pytest.raises(ValueError, match=field):
        Envelope.from_json(json.dumps(wire))
    with pytest.raises(ValueError, match=field):
        replace(envelope, **{field: value})


@pytest.mark.parametrize("value", [
    None, 123, "!", "é", "A" * 22, "A" * 21 + "B==", "A" * 21 + " ==",
])
def test_invalid_base64(envelope, value):
    wire = json.loads(envelope.to_json())
    wire["nonce"] = value
    with pytest.raises(ValueError, match="nonce"):
        Envelope.from_json(json.dumps(wire))


@pytest.mark.parametrize("field", [
    "version", "sender", "recipient", "recipient_key_id", "nonce", "tag", "wrapped_key", "ciphertext",
])
def test_missing_field(envelope, field):
    wire = json.loads(envelope.to_json())
    del wire[field]
    with pytest.raises(ValueError):
        Envelope.from_json(json.dumps(wire))


def test_unexpected_and_duplicate_fields(envelope):
    wire = json.loads(envelope.to_json())
    with pytest.raises(ValueError):
        Envelope.from_json(json.dumps({**wire, "extra": "value"}))
    with pytest.raises(ValueError, match="Duplicate"):
        Envelope.from_json('{"sender":"other",' + json.dumps(wire)[1:])


@pytest.mark.parametrize("body", [b"\xff", "{", "null", "[]", 123])
def test_invalid_json_body(body):
    with pytest.raises(ValueError):
        Envelope.from_json(body)
