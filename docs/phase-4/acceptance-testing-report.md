# Secure Communication Suite acceptance testing report

**CSE461 · Phase 4 · 16 December 2026**

**11 passed · 0 failed · 1 pending** across the 12 requirements in the [software requirements specification](../phase-1/software-requirements-specification.md). All nine functional and both security requirements passed their specified checks. Final acceptance remains open until a teammate independently repeats the setup and checks for [OR-01](#independent-handoff).

## Test record

| Item | Evidence |
| --- | --- |
| Build | Local snapshot of branch `zeina` based on `1b3a7e1`, including uncommitted integration changes. The base commit alone does not reproduce this build. |
| Environment | Windows, PowerShell, Python 3.14.4, pytest 9.2.0, PyCryptodome 3.24.1, OpenSSL, SQLite and a localhost HTTPS service. See [package versions](../../requirements.txt). |
| Original clean checkout | **152 passed in 170.88 seconds** in an isolated virtual environment before the key-file fixes. The suite included 114 unit tests, 32 API route tests, one local message round trip and five live HTTPS tests. |
| Final dependency check | A second install with the final pins matched all 24 installed package versions and the same source and test files. `pip check` found no conflicts. All 32 route tests passed again in 12.19 seconds. [Handoff record](../network-and-integration-checklist.md#reproducible-handoff) |
| Original report verification | All 152 tests collected. The 114 unit tests and local round trip passed again in 35.43 seconds. |
| Earlier pre-commit run | Before restoring Member 2’s files, 163 tests and 14 subtests passed in 169.27 seconds. |
| Current integration on `zeina` | **163 tests and 14 subtests passed in 208.92 seconds** with Member 2's original modules and tests from `1b3a7e1`. All five live HTTPS tests passed. The CLI tests cover [malformed files](../../tests/unit/test_cli.py#L155), [seven reserved usernames](../../tests/unit/test_cli.py#L174), [competing setup attempts](../../tests/unit/test_cli.py#L197) and [invalid metadata](../../tests/unit/test_cli.py#L219). |

Each requirement counts once, even when several tests cover it. **Pass** means the stated checks succeeded, **fail** means an observed result contradicted an expected result, and **pending** means required evidence is missing.

## Functional requirements

| ID | Acceptance check | Observed result | Verdict |
| --- | --- | --- | --- |
| FR-01 | Register a unique account, verify credentials and expire sessions. | Alice registered and signed in. Duplicate registration returned 409 and preserved her password. A wrong password, unknown account and expired token each returned 401. [Account routes](../../tests/integration/test_account_routes.py#L29) | **Pass** |
| FR-02 | Reopen Bob's encrypted private key after restarting the client. Reject a wrong passphrase. | A second process reopened Bob's saved key with the correct passphrase. A wrong passphrase left the file unchanged. Retrying publication reused the original public key. [CLI retry](../../tests/unit/test_cli.py#L75) · [Key files](../../tests/unit/test_key_management.py#L41) | **Pass** |
| FR-03 | Bind a public key to its owner and verify authenticated lookup. | Alice retrieved Bob's PEM and matching SHA-256 fingerprint. An invalid bearer token returned 401. Replacing the registered key returned 409. A fingerprint mismatch stopped the client before submission. [Directory](../../tests/integration/test_key_directory_routes.py#L34) · [CLI](../../tests/unit/test_cli.py#L128) | **Pass** |
| FR-04 | Use a fresh AES key and nonce for each message. Reject changes before displaying text. | Two messages decrypted exactly with distinct keys and nonces. Changing the ciphertext, tag or sender header prevented display of the affected text. The next valid message still appeared. [Round trip](../../tests/integration/test_message_round_trip.py#L16) · [AES-EAX](../../tests/unit/test_block_cipher.py#L92) | **Pass** |
| FR-05 | Wrap a 32-byte AES key with RSA-OAEP for the intended recipient. | Bob recovered the 32-byte key from a 384-byte wrapped key and decrypted the payload. Alice's private key failed to unwrap it. [RSA](../../tests/unit/test_public_key.py#L15) · [Recipient check](../../tests/integration/test_message_round_trip.py#L26) | **Pass** |
| FR-06 | Verify SHA-256 after authenticated decryption. | The digest for `abc` matched the known vector. A matching digest passed. A message with a valid EAX tag and incorrect digest failed verification and its text stayed hidden. [Hashing](../../tests/unit/test_hashing.py#L8) · [Digest rejection](../../tests/unit/test_block_cipher.py#L147) · [Display](../../tests/integration/test_message_round_trip.py#L31) | **Pass** |
| FR-07 | Preserve messages across restart and enforce sender and recipient identity. | Carol's attempt to submit as Alice returned 403. Carol saw no messages even when requesting Bob's inbox by query parameter. After a server process restart Bob's old token returned 401. Signing in again recovered the same ID, envelope and plaintext. [Live restart and isolation](../../tests/integration/test_https_inbox.py#L89) | **Pass** |
| FR-08 | Verify the HTTPS certificate chain and hostname. | Accounts, key lookup, delivery and retrieval worked with the configured CA and `localhost`. A different CA and a connection using `127.0.0.1` with the trusted CA each raised a certificate verification error. [Trusted flow](../../tests/integration/test_https_inbox.py#L148) · [TLS rejection](../../tests/integration/test_https_inbox.py#L236) | **Pass** |
| FR-09 | Validate envelope fields and enforce 1–4,096 UTF-8 bytes. | A missing tag, malformed Base64, unsupported version and short tag returned 400. SQLite contained zero messages after the rejected requests. The client accepted 1 and 4,096 bytes and rejected 0 and 4,097 bytes. [Server validation](../../tests/integration/test_https_inbox.py#L111) · [CLI](../../tests/unit/test_cli.py#L117) · [Round trip](../../tests/integration/test_message_round_trip.py#L21) | **Pass** |

## Security requirements

| ID | Acceptance check | Observed result | Verdict |
| --- | --- | --- | --- |
| SR-01 | Inspect password records, stored envelopes and server logs for exposed secrets. | The account row held a 16-byte salt and 32-byte verifier with scrypt settings `N=131072`, `r=8`, `p=1`. The message row held routing data and the exact encrypted envelope. The database file, SQL dump and captured server logs contained none of the tested password, passphrase, tokens, plaintext, private key or raw AES key markers. [Storage and logs](../../tests/integration/test_https_inbox.py#L190) | **Pass** |
| SR-02 | Check the outgoing request, persisted message and local private-key file. | The client sent the wrapped AES key in the envelope. The outgoing body contained neither the raw AES key nor its Base64 encoding. The live test matched the persisted envelope to the one sent. Bob's encrypted key file required the correct passphrase. [Request](../../src/secure_communication/client/https_client.py#L59) · [Stored envelope](../../tests/integration/test_https_inbox.py#L216) · [Key file](../../tests/unit/test_key_management.py#L41) | **Pass** |

The storage audit checked the specific test values in raw, Base64 and uppercase hexadecimal form. Its scope was the tested files, request body and captured logs. It did not inspect memory dumps or prove that every possible secret representation is absent.

### Supplemental checks

During report preparation, one Python process ran Bob's CLI key setup in a temporary profile and exited. A separate process tried a wrong passphrase, verified that the file bytes stayed unchanged, then reopened the key and read the message. Alice's independently generated RSA key failed to unwrap it.

The same check supplied empty text, 4,097 bytes and 4,096 bytes to the CLI in that order. It captured one serialized `POST /messages` body before network transmission. The recovered text matched the 4,096-byte input, including a multibyte character. This check used temporary profiles and a simulated transport. The separate live HTTPS tests covered delivery and database persistence. These supplemental checks are outside the pytest count.

## Independent handoff

| ID | Acceptance check | Observed result | Verdict |
| --- | --- | --- | --- |
| OR-01 | A teammate follows the instructions from a clean checkout and repeats successful and rejected operations. | The [README](../../README.md) covers installation, CA trust, server startup and separate client terminals. Automated clean installation, server and CLI startup, and positive and negative tests passed. No independent teammate run has been recorded. | **Pending** |

### How to close OR-01

1. A teammate starts from a clean checkout containing the integration changes and follows the [setup instructions](../../README.md#set-up-a-fresh-checkout). Record the revision, Python version and `pip check` result.
2. From the repository root, run the suite in PowerShell. The expected result for this snapshot is 163 passing tests, including the rejection cases.

   ```powershell
   $env:PYTHONPATH = "src"
   .\.venv\Scripts\python.exe -m pytest -q
   ```

3. Follow the [interactive walkthrough](../../README.md#use-the-interactive-inbox). Confirm that Bob reads Alice's message, Carol cannot see it, and a wrong key passphrase reveals no plaintext. Restart the service, sign in again and recover the same message ID and text.
4. Record the teammate's name, date, revision, observed results and any failing steps here. Set OR-01 to **Pass** if all checks succeed or **Fail** if a check fails. Update the summary and [handoff checklist](../network-and-integration-checklist.md#reproducible-handoff) together. Omit passwords, tokens and private keys.

### Teammate run record

Follow the [live demonstration](live-demo.md) on a clean checkout. Replace each dash with the actual observation. The expected outcomes in the walkthrough are not evidence of a completed run.

| Evidence | Teammate's observations |
| --- | --- |
| Teammate and date | — |
| Checkout source, `git rev-parse HEAD` and initial Git status | — |
| Operating system, Python version and `pip check` | — |
| Pytest result and duration | — |
| Server startup and clients connected over HTTPS | — |
| Alice's sent ID and Bob's received ID, sender and text match | — |
| Wrong private-key passphrase result | — |
| Carol's inbox result | — |
| Old session after restart | — |
| Bob's message ID and text match after signing in again | — |
| Failed steps or deviations | — |
| OR-01 verdict | Pending |
