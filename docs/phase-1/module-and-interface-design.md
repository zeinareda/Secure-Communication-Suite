# Secure Communication Suite Module and Interface Design

**CSE461 Cryptography and Security · Phase 1 draft for team review**

The six modules share a versioned message envelope. Agree on the envelope and the input and output of each function before Phase 2 so that unit tests, client code, and the HTTPS service can be built in parallel. Requirement IDs refer to the [software requirements specification](software-requirements-specification.md).

## Main functions of each module

| Module | Proposed functions and behavior | Requirements |
| --- | --- | --- |
| Block cipher | `encrypt_payload(key, payload, header)` creates an EAX cipher and returns `nonce`, `ciphertext`, and `tag`. `decrypt_payload(key, envelope)` authenticates the header and ciphertext before returning the recovered payload. | FR-04 |
| Public-key cryptosystem | `wrap_key(public_key, aes_key)` returns the RSA-OAEP ciphertext for the AES key. `unwrap_key(private_key, wrapped_key)` recovers exactly 32 bytes or reports failure. Both operations select SHA-256 for OAEP and use its matching MGF1. | FR-05, SR-02 |
| Hashing | `digest_message(message_bytes)` returns the raw 32-byte SHA-256 digest. `verify_digest(message_bytes, expected_digest)` recomputes the digest and compares it with `hmac.compare_digest`. | FR-06 |
| Key management | `generate_key_pair()` creates a 3072-bit RSA key pair. `save_private_key(...)` and `load_private_key(...)` handle the encrypted local file. `register_public_key(...)` validates and stores the public key for the caller. `lookup_public_key(username)` returns the public key and its identifier. | FR-02, FR-03, SR-02 |
| Authentication | `register_account(...)` stores a salted scrypt verifier. `authenticate(...)` verifies the password and starts a session. `require_session(token)` returns the account for a valid token and rejects missing, invalid, or expired tokens. | FR-01, FR-07, SR-01 |
| Internet services security | `submit_message(session, envelope)` validates and saves an encrypted message. `list_inbox(session)` selects messages for the authenticated user. The HTTPS client handles sign-in, key lookup, delivery, and receiving, and calls the crypto modules locally. | FR-07 through FR-09, OR-01 |

## Message envelope version 1

| Field | Format |
| --- | --- |
| `version` | JSON integer `1`. |
| `sender`, `recipient` | Canonical account usernames using 3 to 32 lowercase ASCII letters, digits, or underscores. The service checks `sender` against the session. |
| `recipient_key_id` | Lowercase hex SHA-256 fingerprint of the RSA public key's DER-encoded SubjectPublicKeyInfo. |
| `wrapped_key` | Base64 of the 384-byte RSA-OAEP ciphertext for the 32-byte AES key. |
| `nonce`, `tag` | Base64 of 16 bytes each. |
| `ciphertext` | Base64 of 33 to 4,128 bytes. AES-EAX encrypts the 32-byte digest followed by 1 to 4,096 bytes of UTF-8 text. |

Both clients reconstruct the EAX associated data from `version`, `sender`, `recipient`, and `recipient_key_id` as UTF-8 JSON with sorted keys and compact separators `(',', ':')`. The recipient checks that the envelope targets their local key, verifies the tag, then splits the recovered payload at byte 32. If tag verification, digest comparison, or UTF-8 decoding fails, the client reports a failed message and skips display of the body. [PyCryptodome EAX](https://www.pycryptodome.org/src/cipher/modern#eax-mode)

## HTTPS interface

The client sends credentials only to registration or login over verified HTTPS. The other routes require `Authorization: Bearer <token>`. The server derives the current account from that session for all protected operations.

| Route | Request and successful result |
| --- | --- |
| `POST /accounts` | `username` and `password`. Returns `201` on account creation. |
| `POST /sessions` | `username` and `password`. Returns `200` with an opaque token and expiration time. |
| `PUT /account/public-key` | `public_key_pem`. The authenticated caller sets the key for their own account. Returns `200` with the fingerprint. Repeating the same publication succeeds. |
| `GET /keys/{username}` | Returns `200` with `public_key_pem` and `key_id` for the named account. The sender checks the returned fingerprint against the returned key before wrapping the AES key. |
| `POST /messages` | A version 1 envelope. Returns `201` with `message_id` after validation and storage. |
| `GET /inbox` | Returns `200` with an `items` array of message IDs and envelopes for the current account. The request takes its inbox owner from the session. |

Use `400` for invalid input, `401` for invalid credentials or sessions, `403` for a sender and account mismatch, `404` for a missing recipient key, and `409` for a duplicate account, attempted key replacement, or stale recipient key identifier. Validate envelope fields and decoded lengths before inserting the record.

## Storage and key lifecycle

- **Accounts and sessions.** SQLite stores the username, a random 16-byte password salt, scrypt parameters, and the verifier. Use `hashlib.scrypt` with `n=2**17`, `r=8`, `p=1`, and a 256 MiB `maxmem` limit. Verify with a constant-time comparison. Keep sessions in memory with 32 random bytes of token entropy and a 30-minute lifetime. After a service restart, the client signs in again. [OWASP Password Storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html#scrypt) · [Python scrypt](https://docs.python.org/3/library/hashlib.html#hashlib.scrypt)
- **Public keys and private keys.** SQLite stores the validated RSA public key and its fingerprint for each account. The server accepts only a public RSA key of the designated size. The client saves its PKCS#8 PEM with `PBKDF2WithHMAC-SHA256AndAES256-CBC` protection before publication so it can retry registration with the same public half. Keep private-key files and demo TLS private keys out of version control. [PyCryptodome RSA key export](https://www.pycryptodome.org/src/public_key/rsa)
- **Inbox.** SQLite stores the message ID and validated envelope together, with the recipient username available for the account-filtered query. Use parameterized queries. Keep message bodies, credentials, and raw tokens out of application logs.

## First integration checkpoint

Create one in-memory envelope from a sample message and Bob's test public key. Pass its serialized form to the receive path and recover the original message. Run the same test a second time with a distinct message so it exercises a fresh AES key, nonce, and cipher. Keep that envelope test as the contract between the crypto code and the HTTPS workflow.
