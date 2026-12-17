# Secure Communication Suite live demo

Run four PowerShell terminals on **one computer**. The server listens on localhost. Alice sends a message, Bob decrypts it and Carol checks that her inbox stays empty. A server restart then shows which data survives.

## 1. Start clean

Use Git for Windows, Python 3.14 and OpenSSL. The certificate generator can use the copy of OpenSSL bundled with Git for Windows. In terminal 1, clone `main` into a new folder so previous accounts and messages won't affect the demo.

```powershell
git clone --branch main https://github.com/zeinareda/Secure-Communication-Suite.git SCS-demo
Set-Location .\SCS-demo
Get-Location
```

Copy the full folder path printed by `Get-Location` for the other terminals. Stay in that folder and run the following commands.

```powershell
git rev-parse HEAD
git status --porcelain
python --version
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pip check
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m pytest -q
```

Expect no output from `git status --porcelain`, `No broken requirements found.` from pip and a passing test suite. The tests create temporary databases and certificates. The interactive demonstration uses its own files.

## 2. Open the service and clients

**Terminal 1 · Server** — Generate certificates once in the new checkout. Start the server and wait for application startup to complete.

```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m secure_communication.server.demo_tls
.\.venv\Scripts\python.exe -m secure_communication.server
```

**Terminals 2, 3 and 4 · Bob, Alice and Carol** — Open three more PowerShell terminals. In each one, replace the example path below with the full path from step 1, then run the block.

```powershell
Set-Location "C:\path\to\SCS-demo"
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m secure_communication.client.cli
```

Expect `guest>`. The client trusts the local demo CA and verifies `localhost`. If port 8443 is busy, append the same option, such as `--port 8444`, to the server and all three CLI commands, including the restart. Keep the certificate files, database and profiles on the demo machine.

## 3. Demonstrate delivery and rejection

Enter one command at a time at the client prompt. Wait for each question before entering a username, password or message. Secret prompts show no characters. Use disposable credentials.

| Order | Terminal | What to enter | What to verify |
| --- | --- | --- | --- |
| 1 | 2 · Bob | `register`, username `bob`, account password. Then `login` with the same credentials. | The prompt becomes `bob>`. |
| 2 | 2 · Bob | `setup-key`, then enter and confirm a separate private-key passphrase. | `Public key registered.` Bob's encrypted private key stays on this machine. |
| 3 | 3 · Alice | Register and log in as `alice`. Enter `send`, recipient `bob`, message `Hello Bob!`. | `Sent message <ID> to bob.` Record the actual number. Alice only needs a key pair to receive replies. |
| 4 | 2 · Bob | Enter `inbox`. First supply a deliberately wrong, nonempty key passphrase. | An error mentions an invalid file or incorrect password. No message text appears. |
| 5 | 2 · Bob | Enter `inbox` again with the correct key passphrase. | `[<ID>] alice: Hello Bob!` The ID must match Alice's receipt. |
| 6 | 4 · Carol | Register and log in as `carol`. Enter `inbox`. | `Inbox is empty.` Carol cannot see Bob's delivery. |

**What to explain.** Alice's client encrypts the message and its digest with a fresh AES key, then wraps that key with Bob's RSA public key. The server uses the session to choose the inbox. Bob's passphrase unlocks his private key locally. The client verifies the message before printing it.

## 4. Restart and recover

1. Leave Bob's client open. In terminal 1 press Ctrl+C and wait for the server to exit.
2. In the same terminal run `.\.venv\Scripts\python.exe -m secure_communication.server` again. Reuse the same port, certificates and database. Wait for startup.
3. At Bob's prompt run `inbox`. Expect `Authentication failed. Use login again.` The server discarded the old session.
4. Enter `login` as `bob` with the **account password**. Run `inbox` with the **original key passphrase**. Verify the same message ID, sender and text. Do not register again, generate another key or resend the message.
5. Enter `quit` in all clients. Stop the server with Ctrl+C.

## 5. Check the results

The demo succeeds when Bob can read Alice's message only with the correct passphrase, Carol's inbox stays empty, and Bob can recover the same message after signing in again following a restart. The old session must be rejected.

If a check fails, record the Git revision, Python version, failing step and error message. See [troubleshooting](../README.md#local-files-and-troubleshooting) for common issues. Keep passwords, private keys, bearer tokens and the generated `local/` folder private.
