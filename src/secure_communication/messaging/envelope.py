"""Version 1 message envelopes shared by the CLI and HTTPS service."""

import base64
import json
import re
from dataclasses import asdict, dataclass, fields


_USERNAME = re.compile(r"[a-z0-9_]{3,32}")
_KEY_ID = re.compile(r"[0-9a-f]{64}")
_BYTE_LENGTHS = {
    "wrapped_key": (384, 384),
    "nonce": (16, 16),
    "tag": (16, 16),
    "ciphertext": (33, 4128),
}


@dataclass(frozen=True)
class EnvelopeHeader:
    sender: str
    recipient: str
    recipient_key_id: str
    version: int = 1

    def __post_init__(self):
        if type(self.version) is not int or self.version != 1:
            raise ValueError("Expected envelope version 1")
        for name in ("sender", "recipient"):
            value = getattr(self, name)
            if not isinstance(value, str) or not _USERNAME.fullmatch(value):
                raise ValueError(f"Invalid {name} username")
        if not isinstance(self.recipient_key_id, str) or not _KEY_ID.fullmatch(self.recipient_key_id):
            raise ValueError("Invalid recipient_key_id fingerprint")

    def canonical_bytes(self) -> bytes:
        """Return the EAX associated data, available before encryption and after parsing."""
        return json.dumps(asdict(self), sort_keys=True, separators=(",", ":")).encode("utf-8")


_HEADER_FIELDS = tuple(field.name for field in fields(EnvelopeHeader))
_WIRE_FIELDS = set(_HEADER_FIELDS).union(_BYTE_LENGTHS)


def _unique_fields(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError("Duplicate envelope field")
        result[name] = value
    return result


@dataclass(frozen=True)
class Envelope:
    header: EnvelopeHeader
    wrapped_key: bytes
    nonce: bytes
    tag: bytes
    ciphertext: bytes

    def __post_init__(self):
        if not isinstance(self.header, EnvelopeHeader):
            raise ValueError("Expected an EnvelopeHeader")
        for name, (minimum, maximum) in _BYTE_LENGTHS.items():
            value = getattr(self, name)
            if not isinstance(value, bytes) or not minimum <= len(value) <= maximum:
                raise ValueError(f"Invalid {name} bytes or length")

    def to_json(self) -> bytes:
        """Serialize the flat wire object as UTF-8 JSON with standard Base64."""
        wire = asdict(self.header)
        for name in _BYTE_LENGTHS:
            wire[name] = base64.b64encode(getattr(self, name)).decode("ascii")
        return json.dumps(wire, separators=(",", ":")).encode("utf-8")

    @classmethod
    def from_json(cls, data: bytes | str) -> "Envelope":
        """Parse a JSON message body. Invalid envelopes raise ValueError."""
        if isinstance(data, bytes):
            data = data.decode("utf-8")
        if not isinstance(data, str):
            raise ValueError("Expected UTF-8 JSON text or bytes")
        try:
            wire = json.loads(data, object_pairs_hook=_unique_fields)
        except RecursionError as exc:
            raise ValueError("Expected a flat envelope object") from exc
        if not isinstance(wire, dict) or wire.keys() != _WIRE_FIELDS:
            raise ValueError("Expected the eight version 1 envelope fields")

        header = EnvelopeHeader(**{name: wire[name] for name in _HEADER_FIELDS})
        decoded = {}
        for name, (_, maximum) in _BYTE_LENGTHS.items():
            encoded = wire[name]
            if not isinstance(encoded, str) or len(encoded) > 4 * ((maximum + 2) // 3):
                raise ValueError(f"Invalid {name} encoding or length")
            try:
                value = base64.b64decode(encoded, validate=True)
            except ValueError as exc:
                raise ValueError(f"Invalid {name} Base64") from exc
            if base64.b64encode(value).decode("ascii") != encoded:
                raise ValueError(f"Expected canonical Base64 for {name}")
            decoded[name] = value
        return cls(header=header, **decoded)
