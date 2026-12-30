# Fleet Implementation Status

Last updated: 2026-12-31

## Implemented in code

### Phase 1 — Main-node foundation
- Main PC remains the only MCP endpoint and coordinator.
- Persistent SQLite fleet registry, local main-node identity and hardware inventory.
- Nodes dashboard and fleet inventory/health MCP tools.
- Existing `start.bat`, OAuth, workspace approvals and write-lock flow remain unchanged.

### Phase 2 — Enrollment, installer and Windows service
- Separate coordinator identity and Node CA keys protected with Windows DPAPI.
- Signed, short-lived, single-use enrollment invitations and worker proof-of-possession.
- Main-dashboard approval/rejection/revocation and worker client certificate issuance.
- Self-contained PyInstaller builds for `RobistNodeAgent.exe` and `RobistNodeSetup.exe`.
- Installer prompts for invitation and coordinator fingerprint, enrolls, migrates worker private-key protection from user DPAPI to machine-scope DPAPI, applies ProgramData ACLs, installs the SCM service and configures bounded restart recovery.
- Service starts automatically and runs without a separate MCP server or Cloudflare Tunnel on the worker.

### Phase 3 — Authenticated control/heartbeat channel
- Main PC starts a TLS 1.3 mTLS listener on TCP 8766 after the MCP process is restarted with this code.
- Main advertises `_robist-builder._tcp.local.` through mDNS/DNS-SD.
- Secondary agent discovers the main coordinator and validates its coordinator URI identity and Node CA chain.
- Direct LAN worker connections require the issued client certificate and private-key possession.
- HTTPS relay fallback uses worker-signed heartbeat messages and coordinator-signed acknowledgements through the existing Cloudflare Tunnel route.
- Heartbeat nonces are replay-protected; worker certificate, registry status, node ID and public-key binding are checked on each heartbeat.
- Main marks authenticated workers online and marks them offline after 45 seconds without a heartbeat.

## Not complete / release blockers

- Production Authenticode signing: no organization-issued code-signing certificate/private key was configured. Current EXEs are unsigned development artifacts.
- The offline Robist trust-root ceremony is not implemented; first trust still uses the explicit SHA-256 fingerprint ceremony.
- Physical installation and service start/stop/recovery on the GPU PC and work laptop have not been performed.
- The direct LAN mTLS and relay paths have unit/integration coverage but still need a real three-PC network acceptance run, firewall/mDNS validation, sleep/resume and main-node restart testing.
- No remote command, file, test, desktop or GPU execution is enabled.
- No signed update/rollback, certificate renewal or unattended re-pair workflow.
- No full security acceptance suite or independent review.

## Build artifacts

Built on the main Windows development PC:
- `dist/RobistNodeAgent.exe`
- `dist/RobistNodeSetup.exe`
- `dist/build-info.json`

Build metadata explicitly reports `unsigned-development-build`. Do not treat these as production-trusted installers.

## Security boundary

Discovery never authorizes a node. A worker becomes Online only after authenticated mTLS or a signed relay heartbeat accepted by the main coordinator. Approval grants identity/connectivity only, not command execution. The main PC remains authoritative for trust, policy and revocation.

See `AGENT-fleet-phase2-packaging-phase3-transport.md`, `AGENT-fleet-phase2-enrollment.md`, `node_agent/README.md` and `docs/MULTI_NODE_FLEET_ARCHITECTURE.md`.
