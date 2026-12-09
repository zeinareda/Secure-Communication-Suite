# Secure Communication Suite Project Plan

**CSE461 Cryptography and Security · Phase 1 draft for team review**

Build a Python inbox that lets one signed-in account send an encrypted text message to another over HTTPS. The sender encrypts the message on their device. The service stores the encrypted envelope, and the recipient decrypts and verifies the message on their device. The planned demonstration uses two command-line clients and a local HTTPS service. [Course project brief](../../crypto-project.pdf)

## Team responsibilities

| Owner | Implementation | Phase 1 responsibility | Reviewer |
| --- | --- | --- | --- |
| Member 1 | AES-EAX block cipher, SHA-256 message hashing, and their unit tests | Specify the encrypted payload and the encrypt and verify interfaces | Member 2 |
| Member 2 | RSA-OAEP and key management, including generation, distribution, storage, and tests | Specify how clients obtain public keys and protect private keys | Member 3 |
| Member 3 | Account registration, password verification, sessions, and access-control tests | Lead the requirements specification and describe the account and session flows | Member 4 |
| Member 4 | HTTPS API, command-line workflow, inbox persistence, and integration tests | Maintain the project plan, API interface, and integration checklist | Member 1 |

Each owner contributes the design, tests, and demo for their module. Member 4 coordinates integration and is the proposed single submitter. Assign the four member names at kickoff.

## Milestones and dependencies

| Required phase | Deliverables | End-of-phase demonstration |
| --- | --- | --- |
| 1. Design and planning | Project plan, software requirements specification, architecture design, and module and interface design | Walk through one Alice-to-Bob message. Explain the six components, algorithm choices, and module functions. Agree on the interfaces and review the acceptance checks. |
| 2. Cryptographic modules | Working block cipher, public-key encryption, and hashing modules with unit tests | Generate a test RSA key pair. Encrypt and verify two messages in succession locally, recover the AES keys with the recipient's private key, and show the result for modified ciphertext. |
| 3. Key management and authentication | Working key generation, distribution, encrypted private-key storage, and account authentication | Register Bob's public key, retrieve it by account, reopen Bob's encrypted key file, and demonstrate valid and invalid sign-ins. |
| 4. Integration and testing | Integrated suite, test cases, and recorded test results | Run the HTTPS send and receive flow, recover messages after a service restart, inspect ciphertext at rest, and show the access-control and integrity checks. |

After the Phase 1 interface review, Members 1 and 2 can build and join the local cryptographic flow while Member 3 builds authentication and Member 4 works against sample envelopes. Key management builds on the RSA module. The real HTTPS workflow joins the crypto, key directory, session, and storage implementations after each is available. Keep the local round trip runnable during integration.

Use one Git repository, a work item per module, and a peer review before each merge. Hold a short progress meeting during each phase and present and demonstrate the deliverables at the phase review. Record demo evidence and review decisions in the repository.

For an initial schedule, budget one team session to finish the Phase 1 review, two to three work sessions each for Phases 2 and 3, and two to three for Phase 4, including a demo rehearsal. Put calendar dates against the milestones at kickoff once the course deadline and team availability are confirmed.

## Kickoff checklist

- Assign names and confirm the submission owner and course dates.
- Confirm any course expectations for libraries, the example threaded worker, and the user interface.
- Review requirements `FR-01` through `FR-09` and agree on the version 1 message envelope and API. Walk through what Alice, the server, and Bob each receive and store.
- Create the shared repository and work items. Open the first joint work item for Members 1 and 2 to complete an in-memory `Hello Bob` round trip with test keys.

## Phase 1 documents

- [Software requirements specification](software-requirements-specification.md)
- [Architecture design](architecture-design.md)
- [Module and interface design](module-and-interface-design.md)
