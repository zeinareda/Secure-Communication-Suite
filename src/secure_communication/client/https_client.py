"""HTTPS client for account and encrypted inbox operations."""

import json
import ssl
from contextlib import closing
from http.client import HTTPSConnection
from pathlib import Path
from urllib.parse import quote

from secure_communication.messaging.envelope import Envelope


class APIError(Exception):
    def __init__(self, status: int, detail: str):
        self.status = status
        self.detail = detail
        super().__init__(f"HTTP {status}: {detail}")


class HTTPSClient:
    def __init__(self, ca_file: str | Path, host: str = "localhost", port: int = 8443):
        self._host = host
        self._port = port
        self._context = ssl.create_default_context(cafile=str(ca_file))
        self._token: str | None = None

    def _request(self, method: str, path: str, body: bytes | None = None, *, protected=False):
        headers = {"Accept": "application/json"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        if protected and self._token is not None:
            headers["Authorization"] = f"Bearer {self._token}"
        with closing(HTTPSConnection(self._host, self._port, context=self._context, timeout=10)) as conn:
            conn.request(method, path, body=body, headers=headers)
            response = conn.getresponse()
            data = response.read()
            if not 200 <= response.status < 300:
                if protected and response.status == 401:
                    self._token = None
                try:
                    error = json.loads(data)
                except ValueError:
                    error = {}
                detail = error.get("detail", response.reason) if isinstance(error, dict) else response.reason
                raise APIError(response.status, str(detail))
            return json.loads(data)

    def register(self, username: str, password: str) -> dict:
        body = json.dumps({"username": username, "password": password}).encode()
        return self._request("POST", "/accounts", body)

    def login(self, username: str, password: str) -> dict:
        self._token = None
        body = json.dumps({"username": username, "password": password}).encode()
        session = self._request("POST", "/sessions", body)
        self._token = session["token"]
        return session

    def send_message(self, envelope: Envelope) -> int:
        result = self._request("POST", "/messages", envelope.to_json(), protected=True)
        return result["message_id"]

    def register_public_key(self, public_key_pem: str) -> dict:
        body = json.dumps({"public_key_pem": public_key_pem}).encode()
        return self._request("PUT", "/account/public-key", body, protected=True)

    def lookup_public_key(self, username: str) -> dict:
        return self._request("GET", f"/keys/{quote(username, safe='')}", protected=True)

    def get_inbox(self) -> list[tuple[int, Envelope]]:
        result = self._request("GET", "/inbox", protected=True)
        return [
            (item["message_id"], Envelope.from_json(json.dumps(item["envelope"])))
            for item in result["items"]
        ]
