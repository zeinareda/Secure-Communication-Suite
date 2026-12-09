# Secure Communication Suite Architecture Design

**CSE461 Cryptography and Security · Phase 1 draft for team review**

The Python clients perform content encryption and decryption. The HTTPS service verifies account credentials, serves the public-key directory, and routes and stores encrypted messages. SQLite holds the account records, public keys, and inbox envelopes. A local passphrase-encrypted key file holds each client's RSA private key. [Course project brief](../../crypto-project.pdf)

Use PyCryptodome for AES, RSA, and private-key serialization, and Python's standard library for SHA-256, scrypt, TLS trust, and SQLite access. The local service uses a demo CA and a server certificate for `localhost`. Each client loads the demo CA certificate into its HTTPS trust configuration. [PyCryptodome reference](https://www.pycryptodome.org/) · [Python ssl](https://docs.python.org/3/library/ssl.html#security-considerations)

## Key components

| Required module | Runs on | Responsibility |
| --- | --- | --- |
| Block cipher | Client | Encrypt the message payload and authenticate it together with its routing header. |
| Public-key cryptosystem | Client | Encrypt the AES key with the recipient's RSA public key and recover it with their RSA private key. |
| Hashing | Client | Compute and verify the SHA-256 digest of the plaintext message. |
| Key management | Client and service | Generate and protect private keys locally. Register and distribute public keys through the authenticated directory. |
| Authentication | Client and service | Prompt for credentials, verify passwords, and associate protected requests with an account. |
| Internet services security | Client and service | Enforce verified HTTPS, accept and persist encrypted messages, and return only the signed-in user's inbox. |

```mermaid
flowchart LR
    A["Alice CLI<br/>Encrypt and wrap key"]
    S["HTTPS inbox service<br/>Authentication, public keys, routing"]
    D[("SQLite<br/>Accounts, public keys, encrypted inbox")]
    B["Bob CLI<br/>Unwrap key, decrypt and verify"]
    A -->|"Look up Bob's key and send envelope"| S
    S -->|"Store and retrieve records"| D
    B -->|"Sign in and request inbox"| S
    S -->|"Return encrypted envelope over HTTPS"| B
```

## Cryptographic techniques

| Technique | Decision and purpose |
| --- | --- |
| AES-256 in EAX mode | Encrypt the payload with a fresh, cryptographically random 32-byte key and 16-byte nonce for every message. The 16-byte EAX tag protects the ciphertext and binds its routing header. Create a new cipher for each message, including when adapting the brief's worker example. [PyCryptodome EAX](https://www.pycryptodome.org/src/cipher/modern#eax-mode) |
| RSA-3072 with OAEP and SHA-256 | Encrypt the 32-byte AES key under the recipient's public key. Both clients use the same OAEP hash and mask generation parameters. [PyCryptodome RSA-OAEP](https://www.pycryptodome.org/src/cipher/oaep) |
| SHA-256 | Compute a 32-byte digest of the message text and place it inside the encrypted payload. After EAX tag verification, recompute and compare the digest before displaying the text. [Python hashlib](https://docs.python.org/3/library/hashlib.html) |
| Encrypted PKCS#8 | Save each RSA private key locally in an encrypted PKCS#8 PEM file using a separate passphrase. [PyCryptodome RSA key export](https://www.pycryptodome.org/src/public_key/rsa) |
| Password authentication with scrypt | Store a per-account salt and password verifier. On successful login, issue a random, short-lived bearer token tied to the account. [OWASP Password Storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html#scrypt) |
| TLS for HTTPS | Configure clients to trust the demo CA and verify the server hostname. TLS protects credentials, tokens, key lookups, and envelopes while they travel to and from the service. [Python ssl](https://docs.python.org/3/library/ssl.html#security-considerations) |

## Message and key flow

1. Bob creates an account and signs in. His client generates an RSA key pair, saves the encrypted private key, and publishes the public half under Bob's account.
2. Alice signs in, retrieves Bob's public key, and enters a message. Her client hashes the text, encrypts the digest and text with AES-EAX, and wraps the AES key with RSA-OAEP. It submits the resulting envelope over HTTPS.
3. The service checks Alice's session and the envelope fields. It checks that the sender matches Alice's account and that the recipient key identifier matches Bob's registered key. It stores the envelope and returns a message identifier.
4. Bob requests his inbox with his session. His client loads his private key, unwraps the AES key, verifies and decrypts the envelope, and checks the message digest before displaying the text.

## Trust boundaries

The clients trust the HTTPS service to bind usernames to public keys and enforce inbox access. Bob learns the submitting account through that service. The service can see usernames, delivery metadata, and the encrypted envelope. The message body is encrypted when the service receives it and remains encrypted in SQLite. Private keys and passphrases stay on their respective clients. The prototype assumes that the client devices, demo CA, and server's account and key directory are trusted.

The [module and interface design](module-and-interface-design.md) specifies the fields and validation at each boundary.
