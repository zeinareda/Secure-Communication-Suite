# Secure Communication Suite Software Requirements Specification

**CSE461 Cryptography and Security · Phase 1 draft for team review**

The suite shall allow registered users to exchange encrypted text messages through a Python HTTPS inbox. The sender shall encrypt each message for a named recipient. The recipient shall verify and decrypt it locally. The acceptance run uses Alice and Bob for the message exchange and a third test account to check inbox isolation. [Course project brief](../../crypto-project.pdf)

## Users and operating scope

A sender needs a registered account and a recipient whose public key is registered. The recipient needs their account credentials and the passphrase for their local private-key file. The demonstrator starts one local service and runs the client under separate account profiles. The initial scope is one-to-one messages with 1 to 4,096 UTF-8 bytes of text and one registered RSA key per account.

## Functional requirements and acceptance checks

| ID | The suite shall | Acceptance check |
| --- | --- | --- |
| FR-01 | Register a unique username, verify the account password on sign-in, and issue an expiring session. | Register Alice and sign in. Reject a duplicate username, incorrect credentials, and a protected request with an expired session. |
| FR-02 | Generate each user's RSA key pair on the client and save their private key in a passphrase-encrypted file. | Restart Bob's client and reopen the key file with the correct passphrase. Reject an incorrect passphrase. |
| FR-03 | Associate a public key with the signed-in account and let signed-in senders retrieve a recipient's registered public key. | Publish Bob's key, retrieve it as Alice, and compare the fingerprint. Reject an unauthenticated lookup and a replacement for Bob's registered key. |
| FR-04 | Encrypt each message with AES-EAX using a fresh random AES key and nonce. Transport the nonce and authentication tag with the ciphertext. | Encrypt two consecutive messages and recover both exactly. Modify a ciphertext, its tag, or its authenticated header and confirm the client rejects it before displaying text. |
| FR-05 | Use RSA-OAEP to encrypt the message's AES key for the recipient. Recover it on the recipient's client with the corresponding private key. | Round-trip a 32-byte AES key under Bob's public key. Attempt recovery with Alice's private key and verify that it fails. |
| FR-06 | Compute SHA-256 over the original message bytes, include the digest inside the encrypted payload, and verify the digest after authenticated decryption. | Check a known SHA-256 test vector and verify a matching digest. Use a test payload with a valid EAX tag and an incorrect digest to exercise the digest check. |
| FR-07 | Accept encrypted deliveries, retain the envelopes across service restarts, and return each envelope only to its signed-in recipient. Bind the stored sender to the submitting account. | Send as Alice, restart the service, and sign in again as Bob. Recover the message. Verify a third account's inbox omits Bob's message and reject a submission whose sender differs from the session account. |
| FR-08 | Use HTTPS for account, directory, and inbox requests. Verify the server certificate chain and hostname on the client. | Complete the workflow with the configured demo CA and reject the connection with an untrusted certificate or mismatched hostname. |
| FR-09 | Validate envelope fields, supported version, encoding, and sizes before storage. Reject invalid message text at the client boundary. | Reject missing fields, malformed Base64, an unsupported version, and invalid-size fields without creating inbox rows. Accept a 4,096-byte UTF-8 message and reject an empty message or one larger than that limit. |

## Security and operational requirements

| ID | The suite shall | Acceptance check |
| --- | --- | --- |
| SR-01 | Store each account password as a salted scrypt verifier with its parameters. Keep account passwords, private-key passphrases, private RSA keys, and plaintext message bodies out of server persistence and logs. | Inspect the data and logs from the demo. Confirm the account record contains a salt and verifier, and confirm the inbox row contains routing metadata, ciphertext, and the wrapped AES key. |
| SR-02 | Keep AES message keys in client memory during processing and keep the RSA private key on the client in its encrypted file when saved. | Inspect the send request and the persisted inbox record. The AES key is present only as an RSA-OAEP ciphertext. Inspect the client key file and verify it requires a passphrase. |
| OR-01 | Provide setup and run instructions for the HTTPS service, demo CA trust, and two client profiles. Record pass or fail for each requirement in Phase 4. | A teammate follows the instructions from a clean checkout and repeats the happy path and negative checks. |

The [architecture design](architecture-design.md) defines the trust assumptions. The [module and interface design](module-and-interface-design.md) defines the functions, routes, and message format that implement these requirements.
