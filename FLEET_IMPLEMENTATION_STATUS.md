# Fleet Implementation Status

## Implemented

- Phase 1 main-node foundation: persistent local coordinator/worker identity, SQLite fleet registry, main-PC hardware inventory, Nodes dashboard, and MCP inventory/health tools.
- Phase 2 coordinator and Node CA: separate Ed25519 keys protected with Windows DPAPI and separate self-signed public certificates.
- Short-lived single-use enrollment invitations with random token, signed payload, coordinator fingerprint and challenge nonce.
- Worker proof-of-possession and pending-node registration.
- Main-dashboard invitation creation, explicit approve, reject and revoke actions.
- Enrollment/provisioning HTTP endpoints protected by the one-time invitation token and worker key proof.
- Explicit approval issues a worker client certificate; worker remains `approved`, not `online`, until mTLS transport exists.
- Enrollment-only Windows bootstrap client in `node_agent/enroll.py`, with local DPAPI-protected device key and provisioning signature validation.

## Not implemented

- Robist offline trust-root signing ceremony; current coordinator trust uses explicit SHA-256 fingerprint pinning.
- Authenticode-signed `RobistNodeSetup.exe`, Windows service installation/supervision and unattended recovery.
- LAN discovery, persistent TLS 1.3 mTLS sessions, authenticated Cloudflare relay, heartbeat and reconnect.
- Remote job/file/command/GPU execution, signed updates, certificate renewal and rollback.
- Full security acceptance test suite.

Remote nodes must never be displayed as online or receive execution access before authenticated transport and policy enforcement are implemented.

See `AGENT-fleet-phase2-enrollment.md` and `docs/MULTI_NODE_FLEET_ARCHITECTURE.md` for implementation details and remaining phases.
