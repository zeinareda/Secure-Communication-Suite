# Secure Communication Suite

A CSE461 Python project for sending and receiving encrypted text messages. The source and test files are empty placeholders for implementation in Phases 2 through 4.

## Project structure

| Path | Planned contents |
| --- | --- |
| `docs/phase-1/` | Project plan, software requirements specification, architecture, and module interfaces. |
| `src/secure_communication/crypto/` | AES block cipher, RSA key wrapping, and SHA-256 hashing. |
| `src/secure_communication/key_management/` | Key generation, local key storage, and the public-key directory. |
| `src/secure_communication/authentication/` | Password verification and account sessions. |
| `src/secure_communication/messaging/` | The shared encrypted message envelope. |
| `src/secure_communication/client/` | The command-line interface and HTTPS client. |
| `src/secure_communication/server/` | The HTTPS API, inbox, and SQLite persistence. |
| `tests/unit/` | Tests for individual modules. |
| `tests/integration/` | Tests for the local message round trip and the HTTPS inbox. |
| `requirements.txt` | Python dependency list to fill in during implementation. |

## Phase 1 documents

- [Course brief](crypto-project.pdf)
- [Project plan and team responsibilities](docs/phase-1/project-plan.md)
- [Software requirements specification](docs/phase-1/software-requirements-specification.md)
- [Architecture design](docs/phase-1/architecture-design.md)
- [Module and interface design](docs/phase-1/module-and-interface-design.md)

Use the ignored `local/` directory for generated demo keys, TLS certificates, and SQLite data when implementation begins.
