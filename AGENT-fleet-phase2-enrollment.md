# Agent Notes — Fleet Phase 2 Enrollment Foundation

Date: 2026-12-31

## Objective

Advance the main-PC-controlled multi-node fleet from the implemented Phase 1 foundation. Keep the main PC as the only coordinator and MCP endpoint. All fleet lifecycle decisions must be initiated from the main PC; secondary computers run only the enrollment bootstrap and, in later phases, a lightweight agent.

## Implemented

- Added `src/remote_builder_mcp/fleet_security.py`.
- Created separate Ed25519 coordinator identity and Node CA signing keys, each protected with Windows DPAPI. Public certificates are stored separately.
- Added an explicit SHA-256 coordinator fingerprint-pinning ceremony because the offline Robist trust-root signing service is not available in this environment.
- Added 10-minute single-use enrollment invitations with a random bearer token, signed payload and nonce.
- Added worker proof-of-possession verification before a node can enter the pending registry.
- Added pending/approved/rejected/revoked lifecycle state and worker public-key storage.
- Added 90-day worker client certificate issuance only after main-dashboard approval. Certificates bind the node ID in a URI SAN and include client-auth EKU.
- Added `POST /fleet/enroll` and `POST /fleet/provision` endpoints. They are explicitly exempted from MCP OAuth middleware because the one-time token and worker-key proof are their enrollment authorization; they do not permit jobs or arbitrary execution.
- Added Nodes dashboard actions: Add Computer, Approve Selected, Reject / Revoke.
- Added `node_agent/enroll.py`: validates the pinned coordinator identity and signed invitation, generates and DPAPI-protects a worker key locally, proves possession, submits enrollment, waits for main approval, validates signed provisioning and stores the worker certificate.
- Added `node_agent/README.md`, updated fleet architecture/status docs, README and dependency list.
- Added focused security tests.

## Security boundaries

- No worker is marked Online until a later authenticated mTLS transport exists.
- No remote command, file, test, GPU or desktop execution is enabled.
- The current coordinator identity is self-signed and must be fingerprint-pinned from the main dashboard. Do not claim that it is signed by the production Robist offline root.
- Invitation token is single-use and enrollment-only; the worker private key never leaves the worker.
- Node CA signing key is distinct from coordinator identity key.
- Workspace approval and write-lock policy remain mandatory for all future execution.

## Validation

- `.venv\Scripts\python.exe -m unittest discover -s tests -v`: 13 tests passed.
- `.venv\Scripts\python.exe -m py_compile src\remote_builder_mcp\fleet.py src\remote_builder_mcp\fleet_security.py src\remote_builder_mcp\server.py src\remote_builder_mcp\tray_dashboard.py node_agent\enroll.py`: passed.
- Security tests cover signed invitation validation, token/key proof, pending state, certificate issuance, single-use replay rejection and revocation.
- Full live enrollment between two physical PCs, dashboard interaction, tunnel reachability, mTLS and service installation have not been tested.

## Remaining work

1. Build and Authenticode-sign `RobistNodeSetup.exe`; eliminate the temporary Python bootstrap and design a protected DPAPI identity transition for the Windows service account.
2. Install the secondary agent as a Windows service with startup/recovery.
3. Add LAN discovery and persistent TLS 1.3 mTLS control channel.
4. Add authenticated relay fallback through the main PC's existing Cloudflare Tunnel.
5. Add heartbeat, reconnect, certificate renewal, remote policy enforcement and job routing.
6. Add signed updates, rollback and complete security acceptance tests.

## Commit boundary

Only the Phase 2 implementation, its tests, status/documentation updates and this agent note belong in this change. Preserve unrelated pre-existing working-tree changes such as `.talismanrc`, existing unrelated screenshots, and unrelated edits in `AGENT.md`.
