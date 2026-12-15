"""Authenticated delivery and retrieval of version 1 message envelopes."""

import json
import sqlite3

from fastapi import HTTPException

from secure_communication.messaging.envelope import Envelope
from secure_communication.server import storage


def submit_message(db: sqlite3.Connection, account: str, envelope: Envelope) -> int:
    header = envelope.header
    if header.sender != account:
        raise HTTPException(403, "Envelope sender must match the authenticated account")
    public_key = storage.get_public_key(db, header.recipient)
    if public_key is None:
        raise HTTPException(404, "Recipient has no registered public key")
    if public_key["key_id"] != header.recipient_key_id:
        raise HTTPException(409, "Recipient key fingerprint does not match")
    return storage.save_message(db, envelope)


def list_inbox(db: sqlite3.Connection, account: str) -> list[dict]:
    return [
        {"message_id": message_id, "envelope": json.loads(envelope.to_json())}
        for message_id, envelope in storage.list_inbox(db, account)
    ]
