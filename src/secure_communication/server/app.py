"""Account, public-key directory, and inbox routes for the HTTPS service."""

import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Annotated

from Crypto.PublicKey import RSA
from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, SecretStr

from secure_communication.authentication import passwords, sessions
from secure_communication.messaging.envelope import Envelope
from secure_communication.server import inbox, storage


Username = Annotated[str, Field(pattern=r"^[a-z0-9_]{3,32}$")]


class Credentials(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: Username
    password: Annotated[SecretStr, Field(min_length=1)]


class PublicKeyRegistration(BaseModel):
    model_config = ConfigDict(extra="forbid")
    public_key_pem: Annotated[str, Field(min_length=1, max_length=4096)]

    def public_der(self) -> bytes:
        pem = self.public_key_pem.strip()
        if not pem.startswith(("-----BEGIN PUBLIC KEY-----", "-----BEGIN RSA PUBLIC KEY-----")):
            raise HTTPException(400, "Expected a PEM-encoded RSA public key")
        try:
            key = RSA.import_key(pem)
        except (ValueError, IndexError, TypeError) as exc:
            raise HTTPException(400, "Invalid RSA public key") from exc
        if key.has_private() or key.size_in_bits() != 3072:
            raise HTTPException(400, "Expected a 3072-bit RSA public key")
        return key.export_key(format="DER")


def authenticated_account(authorization: Annotated[str | None, Header()] = None) -> str:
    """FastAPI dependency for routes that need the account behind a bearer token."""
    scheme, _, token = (authorization or "").partition(" ")
    try:
        return sessions.require_session(token.lstrip(" ") if scheme.lower() == "bearer" else "")
    except sessions.InvalidSessionError as exc:
        raise HTTPException(401, "Invalid session", headers={"WWW-Authenticate": "Bearer"}) from exc


async def read_envelope(request: Request) -> Envelope:
    # Parse the original JSON bytes so duplicate field names are still visible.
    try:
        return Envelope.from_json(await request.body())
    except ValueError as exc:
        raise HTTPException(400, "Invalid message envelope") from exc


def create_app(database_path: str | Path = "local/inbox.db") -> FastAPI:
    """Build the application with a file-backed database shared across requests."""
    path = Path(database_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    app = FastAPI(title="Secure Communication Suite")

    @app.exception_handler(RequestValidationError)
    async def invalid_request(request: Request, exc: RequestValidationError) -> JSONResponse:
        # Validation errors can include the submitted password. Return a fixed message.
        return JSONResponse({"detail": "Invalid request"}, status_code=400)

    @app.post("/accounts", status_code=201)
    def register(credentials: Credentials) -> dict[str, str]:
        salt, verifier = passwords.hash_password(credentials.password.get_secret_value())
        with closing(storage.open_database(path)) as db:
            try:
                storage.create_account(db, credentials.username, salt, verifier)
            except sqlite3.IntegrityError as exc:
                if exc.sqlite_errorcode != sqlite3.SQLITE_CONSTRAINT_PRIMARYKEY:
                    raise
                raise HTTPException(409, "Username already registered") from exc
        return {"username": credentials.username}

    @app.post("/sessions")
    def login(credentials: Credentials, response: Response) -> dict[str, str | float]:
        with closing(storage.open_database(path)) as db:
            account = storage.get_account(db, credentials.username)
        if account is None or not passwords.verify_password(
            credentials.password.get_secret_value(), account["salt"], account["verifier"],
            n=account["scrypt_n"], r=account["scrypt_r"], p=account["scrypt_p"],
        ):
            raise HTTPException(401, "Invalid username or password")

        token, expires_at = sessions.issue_session(account["username"])
        response.headers["Cache-Control"] = "no-store"
        return {"token": token, "expires_at": expires_at}

    @app.put("/account/public-key")
    def register_public_key(
        registration: PublicKeyRegistration, account: Annotated[str, Depends(authenticated_account)]
    ) -> dict[str, str]:
        der = registration.public_der()
        with closing(storage.open_database(path)) as db:
            try:
                key_id = storage.register_public_key(db, account, der)
            except ValueError as exc:
                raise HTTPException(409, "Account already has a different public key") from exc
        return {"key_id": key_id}

    @app.get("/keys/{username}", dependencies=[Depends(authenticated_account)])
    def lookup_public_key(username: Username) -> dict[str, str]:
        with closing(storage.open_database(path)) as db:
            record = storage.get_public_key(db, username)
        if record is None:
            raise HTTPException(404, "Account has no registered public key")
        public_key = RSA.import_key(record["public_key_der"]).public_key()
        return {"public_key_pem": public_key.export_key().decode("ascii"), "key_id": record["key_id"]}

    @app.post("/messages", status_code=201)
    def post_message(
        account: Annotated[str, Depends(authenticated_account)],
        envelope: Annotated[Envelope, Depends(read_envelope)],
    ) -> dict[str, int]:
        with closing(storage.open_database(path)) as db:
            return {"message_id": inbox.submit_message(db, account, envelope)}

    @app.get("/inbox")
    def get_inbox(
        response: Response, account: Annotated[str, Depends(authenticated_account)]
    ) -> dict[str, list[dict]]:
        response.headers["Cache-Control"] = "no-store"
        with closing(storage.open_database(path)) as db:
            return {"items": inbox.list_inbox(db, account)}

    return app
