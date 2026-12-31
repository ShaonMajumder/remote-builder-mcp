# Fleet Implementation Status

Last updated: 2026-12-31

## Phase status

| Phase | Status | Remaining |
|---|---|---|
| Phase 0 — Architecture and security contract | Complete | Production trust-root ceremony |
| Phase 1 — Main coordinator | Implemented | Physical fleet validation |
| Phase 2 — Enrollment and Windows Agent | Implemented in code | Authenticode signing, invitation lifecycle polish and physical acceptance |
| Phase 3 — Secure connectivity | Implemented in code | Three-PC LAN/relay acceptance |
| Phase 4A — Hardware and health telemetry | Implemented in code | Validate on installed GPU PC and work laptop |
| Phase 4B — Remote file operations | Implemented in code | Physical LAN/relay worker acceptance, race/expiry hardening and security review pending |
| Phase 4C — Controlled remote execution | Pending | Non-admin execution identity, workspace ACL isolation, process-tree containment and security acceptance |
| Phase 4D — GPU workload orchestration | Pending | Full implementation |
| Phase 5 — Updates and lifecycle | Pending | Full implementation |
| Phase 6 — Security acceptance | Pending | Full release gate |

## Implemented in code

### Phase 1 — Main-node foundation
- Main PC remains the only MCP endpoint and coordinator.
- Persistent SQLite fleet registry, local main-node identity and local hardware inventory.
- Nodes dashboard and fleet inventory/health MCP tools.
- Existing `start.bat`, OAuth, workspace approvals and write-lock flow remain unchanged.

### Phase 2 — Enrollment, installer and Windows service
- Separate coordinator identity and Node CA keys protected with Windows DPAPI.
- Signed, short-lived, single-use enrollment invitations and worker proof-of-possession.
- Main-dashboard approval/rejection/revocation and worker client certificate issuance.
- Self-contained PyInstaller builds for `RobistNodeAgent.exe` and `RobistNodeSetup.exe`.
- Installer migrates worker private-key protection from user DPAPI to machine-scope DPAPI, applies ProgramData ACLs, installs the SCM service and configures bounded restart recovery.
- Service starts automatically and runs without a separate MCP server or Cloudflare Tunnel on the worker.

### Phase 3 — Authenticated control/heartbeat channel
- Main PC starts a TLS 1.3 mTLS listener on TCP 8766.
- Main advertises `_robist-builder._tcp.local.` through mDNS/DNS-SD.
- Secondary agent discovers the main coordinator and validates its coordinator URI identity and Node CA chain.
- Direct LAN worker connections require the issued client certificate and private-key possession.
- HTTPS relay fallback uses worker-signed heartbeat messages and coordinator-signed acknowledgements through the existing Cloudflare Tunnel route.
- Heartbeat nonces are replay-protected; worker certificate, registry status, node ID and public-key binding are checked on each heartbeat.
- Main marks authenticated workers online and marks them offline after 45 seconds without a heartbeat.

### Phase 4A — Remote hardware inventory and health telemetry
- Added `node_agent/telemetry.py` for bounded CPU, RAM, disk, NVIDIA GPU and top-process telemetry. Process command lines and file contents are never collected.
- Worker attaches telemetry to both LAN and HTTPS-relay heartbeat messages.
- The worker Ed25519 signature covers the heartbeat identity, timestamp, nonce and exact telemetry payload.
- Main validates telemetry schema, timestamp, value bounds, collection limits and 8 KiB maximum before persisting it.
- Latest telemetry and collection timestamp are stored in the main SQLite fleet registry.
- Added `get_fleet_telemetry` MCP tool and telemetry-backed remote `node_health_check`.
- Nodes dashboard displays CPU/RAM utilization, GPU names and telemetry age.
- Added `psutil` as an explicit dependency.

### Phase 4B — Remote file operations (implemented in code)
- Added coordinator-owned per-node remote workspace grants. Each grant maps a remote worker folder to a live main-side workspace approval and MCP session; write grants require the main approval to be write-enabled.
- Added `fleet_remote_workspace_grants` and `fleet_remote_file_jobs` SQLite tables, bounded job expiry, result state and fleet audit events.
- Added coordinator-signed, short-lived, node-bound file-task envelopes delivered in authenticated LAN mTLS and signed HTTPS relay heartbeat acknowledgements.
- Added worker-side task signature, target node, grant ID, operation, absolute root, expiry and argument-bound validation before execution.
- Connected confined worker primitives for tree, search, read, write, edit and read-only diff.
- Worker signs results with its enrolled device key; the coordinator verifies worker signature, node/job binding and replay-safe duplicate results before storing them.
- Added local worker result caching so a lost heartbeat acknowledgement does not repeat a completed file operation.
- Added MCP tools: `grant_remote_workspace`, `list_remote_workspace_grants`, `revoke_remote_workspace`, `remote_file_tree`, `remote_file_search`, `remote_file_read`, `remote_file_write`, `remote_file_edit` and `remote_file_diff`.
- Write operations revalidate the underlying local workspace approval and global write lock before queuing. Remote jobs have bounded wait times and explicit timeout/failure states.
- Added signed task/result, tamper, wrong-node, grant revocation, write-lock and TLS 1.3 dispatch integration tests.
- Physical worker acceptance over LAN and relay remains pending; Phase 4C arbitrary command execution is still disabled.

## Not complete / release blockers

- Production Authenticode signing: no organization-issued code-signing certificate/private key was configured. Current EXEs are unsigned development artifacts.
- The offline Robist trust-root ceremony is not implemented; first trust still uses the explicit SHA-256 fingerprint ceremony.
- Physical installation and service start/stop/recovery on the GPU PC and work laptop have not been performed.
- The direct LAN mTLS and relay paths still need a real three-PC network acceptance run, firewall/mDNS validation, sleep/resume and main-node restart testing.
- Phase 4A telemetry has automated coverage but has not yet been validated on the two physical secondary PCs.
- Phase 4B remote file operations are implemented in code; physical secondary-PC LAN/relay acceptance remains pending. Phase 4C command execution is intentionally disabled until a non-administrator execution identity, workspace ACL confinement, process-tree containment and secret minimization are implemented and tested. Pytest, desktop/process control and GPU workload execution are not enabled.
- No signed update/rollback, certificate renewal or unattended re-pair workflow.
- No full security acceptance suite or independent review.

## Build artifacts

Existing development artifacts:
- `dist/RobistNodeAgent.exe`
- `dist/RobistNodeSetup.exe`
- `dist/build-info.json`

**Rebuilt for Phase 4B on 2026-12-31:** `RobistNodeAgent.exe` (18,457,535 bytes) and `RobistNodeSetup.exe` (34,930,203 bytes). `dist/build-info.json` records SHA-256 hashes and `unsigned-development-build`. The packaged agent's service CLI usage was smoke-tested. Do not treat these as production-trusted installers until Authenticode signing is completed.

## Security boundary

Discovery never authorizes a node. A worker becomes Online only after authenticated mTLS or a signed relay heartbeat accepted by the main coordinator. Telemetry and file-operation results are signed by the worker identity and validated by the coordinator before storage. Enrollment approval grants identity/connectivity only; remote file access additionally requires an active session-scoped workspace grant backed by a main-side workspace approval. The main PC remains authoritative for trust, policy and revocation.

See `AGENT-fleet-phase4a-telemetry.md`, `AGENT-fleet-phase4b-remote-file-ops.md`, `AGENT-fleet-phase4c-security-gate.md`, `AGENT-fleet-phase2-packaging-phase3-transport.md`, `AGENT-fleet-phase2-enrollment.md`, `node_agent/README.md` and `docs/MULTI_NODE_FLEET_ARCHITECTURE.md`.
