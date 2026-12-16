# Live demo and OR-01 handoff

One person runs all four terminals on **one computer**. Each client connects to its own machine's `localhost`. For a rehearsal, you can drive and narrate. For OR-01, a different teammate performs the run from a fresh checkout on their computer while you observe. Screen sharing is optional. The teammate chooses all demo credentials and reports only the results.

## 1. Start clean

Use PowerShell with Git for Windows and Python 3.14. Once the project owner pushes the fixes to `zeina`, clone that branch into a new folder. The earlier offline bundle predates the key-file regression tests.

```powershell
git clone --branch zeina https://github.com/zeinareda/Secure-Communication-Suite.git SCS-OR01
Set-Location .\SCS-OR01
```

Run the following from the folder containing `requirements.txt`. Compare the revision with the commit the project owner shared.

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

Record the revision, Python version and test summary. Expect no output from `git status --porcelain`, `No broken requirements found.` from pip and 163 passing tests for this snapshot. Stop and record unexpected results. The tests create temporary databases and certificates. The interactive demonstration uses its own files.

## 2. Open the service and clients

**Terminal 1 · Server** — Generate certificates once in the new checkout. Start the server and wait for application startup to complete.

```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m secure_communication.server.demo_tls
.\.venv\Scripts\python.exe -m secure_communication.server
```

**Terminals 2, 3 and 4 · Bob, Alice and Carol** — Open three more terminals in the same checkout. In each, run the following two lines. Use the same working directory after any restart.

```powershell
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

## 5. Record the independent result

The teammate returns the completed [run record](acceptance-testing-report.md#teammate-run-record) to the project owner. A local rehearsal by the original author alone leaves OR-01 pending.

Use **Pass** when every required check succeeds, **Fail** for an observed failure, and **Pending** while evidence is incomplete. For a pass, change the report total to **12 passed · 0 failed · 0 pending**, update the OR-01 row and summary, and tick the [live rehearsal item](../network-and-integration-checklist.md#reproducible-handoff). Keep a record of any failures and the revision used for a rerun. Do not include passwords, private keys, bearer tokens, or the generated `local/` folder.
