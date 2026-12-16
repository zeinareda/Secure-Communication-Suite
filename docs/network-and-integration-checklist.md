# Member 4 network and integration checklist

The CLI uses all three teammates' modules for encrypted delivery over HTTPS. After the key-file fixes, all 163 tests and 14 subtests passed, including five live HTTPS tests. The acceptance report records 11 passes. A teammate can complete OR-01 during the live demo rehearsal.

## Initial repository snapshot

Local branch `zeina` at `981c5b8`, checked December 16, 2026. The local `main` branch points to the same commit. This snapshot covers the checked-out files. Paths below are relative to `src/secure_communication/` unless they begin with `tests/` or `docs/`.

| Area | Evidence in this checkout | Consequence for Member 4 |
| --- | --- | --- |
| Hashing | `crypto/hashing.py` implements `digest_message` and `verify_digest`. Five hashing unit tests exist. | Use the raw digest in the encrypted payload and check it on receipt. |
| Authentication | `authentication/passwords.py` implements `hash_password` and `verify_password`. `authentication/sessions.py` implements `issue_session`, `require_session`, and `revoke_session`. Ten authentication unit tests exist. | Password and session helpers are available. Account persistence, registration, login, and bearer-token handling over HTTPS are pending. |
| AES, RSA, and keys | `crypto/block_cipher.py`, `crypto/public_key.py`, `key_management/key_store.py`, and `key_management/key_directory.py` are empty. | Use fixtures for envelope and route development. The real encrypted round trip depends on Members 1 and 2. |
| Member 4 implementation | All six files are empty: `messaging/envelope.py`, `server/storage.py`, `server/inbox.py`, `server/app.py`, `client/https_client.py`, and `client/cli.py`. | The network service and CLI are at the scaffold stage. |
| Member 4 tests and setup | `tests/unit/test_envelope.py` and both files under `tests/integration/` are empty. The README describes the original scaffold and references an absent `requirements.txt`. | Envelope, HTTPS, and end-to-end behavior still need test evidence and reproducible setup instructions. |

**Test baseline.** With Python 3.14.4, pytest 9.2.0 installed in a temporary directory, and `src` on the Python import path, `python -B -m pytest -q -p no:cacheprovider` collected and passed all 15 existing tests. An installed AnyIO pytest plugin emitted one deprecation warning. The suite currently exercises hashing, passwords, and sessions. Network and integration coverage starts with the unchecked items below.

## Implementation checklist

Use the [module and interface design](phase-1/module-and-interface-design.md) for field definitions, response bodies, and status codes. The [requirements specification](phase-1/software-requirements-specification.md) defines the final acceptance checks.

### Start now

- [x] **Envelope and validation** — `messaging/envelope.py` serializes and parses all eight version 1 fields and produces canonical EAX header bytes. All 46 envelope tests passed, including wire-format, boundary, and invalid-input cases. The full suite passed all 61 tests.
- [x] **SQLite storage** — `server/storage.py` persists account verifiers and scrypt parameters, registered public keys, and encrypted envelopes with message IDs. All five tests in `tests/unit/test_storage.py` passed, covering duplicate accounts, concurrent key registration, failed-write rollback, recipient filtering, and persistence after reopening a temporary database. The full suite passed all 66 tests.
- [x] **Registration and login** — `server/app.py` handles `POST /accounts` and `POST /sessions` using SQLite and the password/session helpers. All 18 in-process route tests in `tests/integration/test_account_routes.py` passed, including duplicate accounts, invalid credentials, successful login, and bearer-token checks on a protected test route. The full suite passed all 84 tests.
- [x] **Inbox operations** — `POST /messages` checks the sender's session and the recipient's registered key fingerprint before saving a validated envelope. `GET /inbox` returns the signed-in account's deliveries. All 11 in-process inbox route tests passed using temporary SQLite storage and sample public keys. The full suite passed all 95 tests.
- [x] **HTTPS transport** — The loopback server uses a certificate for `localhost`. The client trusts the configured demo CA, checks the hostname, and sends bearer tokens on protected requests. Three live socket tests covered successful inbox delivery, API errors, rejection of an untrusted CA, and rejection of a hostname mismatch. The full suite passed all 98 tests. [Local HTTPS setup](../README.md#run-the-localhost-https-service)
- [x] **CLI workflow** — `client/cli.py` exposes registration, login, key setup, send, and inbox actions with separate account profiles and hidden secret prompts. All six CLI tests passed using the team's crypto modules. [CLI instructions](../README.md#use-the-interactive-inbox)

### Connect the other members' implementations

- [x] **Member 1 AES integration** — The CLI calls `generate_key`, `encrypt_payload`, and `decrypt_payload`. Each message uses a fresh AES key and nonce.
- [x] **Public-key directory routes** — The HTTPS client can register a 3072-bit RSA public key for its signed-in account and look up a recipient's PEM and SHA-256 fingerprint. Route tests cover invalid keys, account binding, repeat publication, replacement conflicts, and persistence. The live transport test uses these endpoints before sending a sample envelope.
- [x] **Local key files, with Member 2** — [Client profile handling](../src/secure_communication/client/profile_keys.py) calls Member 2's original `generate_key_pair` and `load_private_key` functions. The CLI validates key files, handles Windows device names and installs an encrypted key only if no existing key would be replaced. Tests cover concurrent setup, publication retries and wrong passphrases.
- [x] **Send path, with Members 1–3** — The CLI checks the recipient's fingerprint, prefixes 1–4,096 bytes of UTF-8 text with its SHA-256 digest, and encrypts the payload with AES-EAX using the routing header as authenticated data. It wraps the AES key with `public_key.encrypt_key` and submits the envelope over HTTPS.
- [x] **Receive path, with Members 1–3** — The CLI fetches the recipient's inbox, checks the local key ID, unwraps the AES key with `public_key.decrypt_key`, verifies the EAX tag and digest, and decodes the text. It skips messages that fail verification.

### Verify and demonstrate

- [x] **Local round trip** — `tests/integration/test_message_round_trip.py` verifies two successive messages at the 1-byte and 4,096-byte UTF-8 boundaries, fresh keys and nonces, rejection of a wrong private key, altered envelopes and a mismatching digest, and display of the next valid message.
- [x] **Full HTTPS inbox** — In `tests/integration/test_https_inbox.py`, Alice sent an encrypted message that only Bob could retrieve. Carol could neither read Bob's inbox nor submit a message as Alice. The server rejected a missing tag, malformed Base64, an unsupported version, and a short tag without saving any rows. A fresh server process rejected Bob's previous token. After signing in again, Bob retrieved the same message ID and envelope and decrypted the original text with his saved key.
- [x] **Storage and logs** — The live HTTPS test used CLI key setup, encryption, and inbox reading with a passphrase-protected RSA key. It checked the persisted envelope and verifier fields and found none of the test password, key passphrase, tokens, plaintext, private key, or raw AES key in the SQLite file, SQL dump, or captured server logs.

### Reproducible handoff

- [x] **Verify dependencies** — [requirements.txt](../requirements.txt) pins the application and test packages. A fresh install passed `pip check` and matched all 24 installed package versions from the full test run. All 32 API route tests passed again with the final pins.
- [x] **Finalize setup instructions** — The [README](../README.md) covers installation, tests, certificate generation, server startup, separate Alice and Bob terminals, and recovery after restart. Verified certificate generation, HTTPS on port 8443, rejection of an unauthenticated inbox request, and CLI startup and exit.
- [x] **Test a clean checkout** — On Windows with Python 3.14.4, cloned a temporary local snapshot including pending changes and created a virtual environment without system packages. All 152 tests passed in 170.88 seconds with `python -m pytest -q`. Git reported a clean checkout afterward.
- [x] **Pre-commit fixes** — Malformed encrypted key files return a CLI error without overwriting the file. Windows device names use safe filenames. The expanded suite passed on `zeina` and `git diff --check` reported no whitespace issues.
- [x] **Acceptance report** — The [Phase 4 report](phase-4/acceptance-testing-report.md) records all 12 requirements. FR-01 through FR-09 and SR-01 through SR-02 passed. OR-01 awaits an independent teammate run.
- [ ] **Live demo rehearsal** — Have a teammate follow the [OR-01 procedure](phase-4/acceptance-testing-report.md#independent-handoff) from a clean checkout. Verify delivery, inbox isolation, wrong-passphrase rejection and recovery after restarting the server. Record the result in the report.
