# Secure Communication Suite

Send encrypted text messages between two command-line clients through a local HTTPS inbox. The server handles sign-in, public-key lookup and message storage. Each client encrypts outgoing messages and decrypts its own inbox.

## Set up a fresh checkout

Use Windows PowerShell and Python 3.14 with pip and venv. The certificate generator and live HTTPS tests also need OpenSSL. On Windows the generator looks for `openssl` on PATH, then checks the copy bundled with Git for Windows.

Open PowerShell in the repository root, where `requirements.txt` and `src` are located. Create the environment once. These commands use its Python executable directly, so activation is optional.

```powershell
python --version
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pip check
```

Expect `No broken requirements found.` The requirements file pins the application and test packages used by the project. Python provides SQLite, TLS support and the hashing functions.

## Run the tests

```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m pytest -q
```

The tests generate temporary certificates, profiles and databases. They start their own servers on available loopback ports, so you can run them before the demo setup. To run just the live HTTPS checks, use `.\.venv\Scripts\python.exe -m pytest -q tests/integration/test_https_inbox.py`.

## Run the localhost HTTPS service

In the first terminal, generate the demo certificates **once**. Skip this block if `local/tls/` already exists. The generator refuses to overwrite it.

```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m secure_communication.server.demo_tls
```

Start the server in the same terminal. On later runs, start here.

```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m secure_communication.server
```

Leave this terminal open. The server binds to loopback on port 8443. Clients connect to `https://localhost:8443`, check the certificate against `local/tls/ca.pem` and verify the hostname `localhost`. The server reads `server.pem` and `server.key` from the same directory. If the port is busy, add the same `--port` value to the server and both clients.

## Use the interactive inbox

Open two more PowerShell terminals at the repository root, one for Bob and one for Alice. Run this block in **each** terminal.

```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m secure_communication.client.cli
```

Enter commands at the client prompt. Use lowercase usernames of 3–32 letters, digits or underscores. Passwords and private-key passphrases are hidden. If an account already exists, skip registration and sign in.

| Terminal | Commands and prompts | Expected result |
| --- | --- | --- |
| Bob | Enter `register`, supply `bob` and a password, then enter `login` and repeat the credentials. | `Signed in as bob.` |
| Bob | Enter `setup-key`. Choose and confirm a private-key passphrase. Keep it for inbox access. | `Public key registered.` |
| Alice | Register and log in as `alice`. Enter `send`, give `bob` as recipient and enter `Hello Bob!`. | The client prints the message ID. |
| Bob | Enter `inbox` and supply the private-key passphrase. | The same ID appears with `alice: Hello Bob!`. |

Messages must contain 1–4,096 UTF-8 bytes. To receive replies, Alice also runs `setup-key`. Use `quit` to close a client and Ctrl+C to stop the server.

To check persistence, restart the server with the same database and sign in again as Bob. Run `inbox` using the original profile and passphrase. The message should reappear. Sessions expire after 30 minutes and end when the server stops.

## Local files and troubleshooting

| Path or symptom | What to know |
| --- | --- |
| `local/inbox.db` | SQLite stores account verifiers, public keys and encrypted envelopes. |
| `local/profiles/user-<username>/<username>.private.json` | The client saves the encrypted private key here. Keep this file and its passphrase to read existing messages. Use `--profiles` to choose a different profile root. |
| Windows device names | Accounts such as `con`, `aux` and `com1` keep their usernames. The CLI prefixes the private-key filename with `~`, for example `local/profiles/user-con/~con.private.json`. |
| Invalid key file or incorrect passphrase | Check the selected profile and retry the original key passphrase. If the file is damaged, restore the original encrypted key from a backup. The client leaves the existing file intact. |
| Key publication failed | Run `setup-key` again with the same profile and passphrase. The client reuses its saved key. |
| Certificate verification failed | Confirm that the client uses the running server's `ca.pem` and the hostname `localhost`. Use `--ca` for a custom CA path. |
| `No module named secure_communication` | Start in the repository root and set `$env:PYTHONPATH = "src"` in that terminal. |

Git ignores `local/` and `.venv/`. Keep the generated keys, database and certificates out of commits.

## How messages travel

The client checks the recipient's public-key fingerprint and encrypts the text and SHA-256 digest with a fresh AES-256-EAX key. RSA-OAEP with SHA-256 wraps that key for the recipient. The server sees the routing header and stores the encrypted envelope. The recipient unlocks the local RSA key, unwraps the AES key and checks the EAX tag and digest before displaying text. The local key store uses scrypt and AES-256-GCM.

### Python client

To inspect the encrypted inbox from Python, start the server and sign in with an existing account. Run this example from the repository root with the virtual environment and `PYTHONPATH` configured as above.

```python
from getpass import getpass
from secure_communication.client.https_client import HTTPSClient

client = HTTPSClient("local/tls/ca.pem")
client.login("bob", getpass("Account password: "))
for message_id, envelope in client.get_inbox():
    print(message_id, envelope.header.sender)
```

The Python client exposes service errors through `APIError.status` and `APIError.detail`. Certificate verification failures raise `ssl.SSLCertVerificationError`.

## Project structure

| Path | Contents |
| --- | --- |
| `src/secure_communication/client/` | Interactive CLI and HTTPS client |
| `src/secure_communication/server/` | HTTPS API, demo certificates, inbox and SQLite storage |
| `src/secure_communication/crypto/` | AES encryption, RSA key wrapping and hashing |
| `src/secure_communication/key_management/` | Key generation, encrypted storage and directory helpers |
| `src/secure_communication/authentication/` | Password verification and account sessions |
| `src/secure_communication/messaging/` | Message envelope and validation |
| `tests/unit/` and `tests/integration/` | Module, API, encrypted delivery and restart tests |

## Project documents

- [Live demonstration and OR-01 handoff](docs/phase-4/live-demo.md)
- [Phase 4 acceptance testing report](docs/phase-4/acceptance-testing-report.md)
- [Project plan and team responsibilities](docs/phase-1/project-plan.md)
- [Software requirements specification](docs/phase-1/software-requirements-specification.md)
- [Architecture design](docs/phase-1/architecture-design.md)
- [Module and interface design](docs/phase-1/module-and-interface-design.md)
- [Network and integration checklist](docs/network-and-integration-checklist.md)
