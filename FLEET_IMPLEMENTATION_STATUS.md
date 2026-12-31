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
| Phase 4C — Controlled remote execution | Read-only implementation in code | Writable workspace staging/writeback, physical worker acceptance, installed-service token validation and independent security review |
| Phase 4D — GPU workload orchestration | In progress | GPU selection and session-scoped VRAM reservations implemented; ComfyUI job lifecycle and artifact retrieval pending |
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
- Physical worker acceptance over LAN and relay remains pending. Phase 4C now provides explicit read-only exact-executable jobs in a verified no-capability, Low-integrity AppContainer; unrestricted shells and workspace writes remain disabled.

### Phase 4C — Controlled remote execution (read-only implementation in code)

- Added coordinator-owned fleet_remote_execution_grants and fleet_remote_execution_jobs. A separate execution grant is bound to one approved worker, one live main-side workspace approval, one MCP session, an exact list of absolute executable paths, a maximum runtime and a short grant lifetime.
- Added coordinator-signed, node-bound, short-lived execution tasks over LAN mTLS and signed HTTPS relay heartbeats. The worker validates the coordinator signature, target node, expiry, exact executable allowlist, bounded arguments and read-only workspace policy.
- Added a per-job AppContainer runner. It verifies the Windows token is an AppContainer with no capabilities and Low integrity before resuming the suspended process. The approved workspace is read/execute only; private temp/profile directories are separately writable.
- The child receives a minimal environment and only standard input/output/error handles. A Windows Job Object enforces process-count, memory and CPU-time limits and kills the process tree on cancellation/close.
- Stdout/stderr are drained through pipes with a combined 64 KiB ceiling. Timeout, cancellation and output overflow terminate the job. The worker continues heartbeats while execution runs, signs results with its device key and caches completed job IDs for replay safety.
- Added MCP tools: grant_remote_execution, remote_execute, get_remote_execution_job, cancel_remote_execution, list_remote_execution_grants and revoke_remote_execution.
- Shell/script-host executables are denied; exact executable paths must be explicitly allowlisted. Workspace approval alone never authorizes execution.
- Writable execution grants are explicitly rejected until staged workspace writeback is implemented and tested. Remote pytest workflows that need to modify project files, desktop/process control and GPU jobs remain pending.
- Automated Windows tests cover AppContainer token/Low integrity, no loopback network, inability to read service-state files or change workspace ACLs, bounded output, cancellation, shell denial, signed task/result verification, replay handling, grant revocation and heartbeat dispatch.
- Physical acceptance on the installed secondary service, descendant-process termination, expiry/revocation during a live job, LAN/relay operation and independent Windows security review remain release gates.

### Phase 4D — GPU capacity-aware selection and reservations (current increment)

- Added `src/remote_builder_mcp/gpu_scheduler.py` and MCP tools `select_gpu_node`, `reserve_gpu_node`, `release_gpu_reservation` and `list_gpu_reservations`.
- Ranks online, trusted GPUs using telemetry no older than 60 seconds; samples the main PC's GPU telemetry on demand.
- Supports minimum free VRAM, GPU model substring, exact node ID, maximum utilization and maximum temperature filters.
- Coordinator-owned reservations are serialized in SQLite, subtract active reservations from fresh reported free VRAM, are bound to the creating MCP session, expire after a bounded TTL and can be explicitly released by their owner.
- Reservation/release actions are recorded in fleet audit events. This prevents the coordinator from allocating the same reported VRAM to concurrent reservations; it does not guarantee that unrelated local GPU processes will not consume VRAM afterward.
- ComfyUI workflow submission and artifact retrieval are still not implemented.
- Eight focused scheduler tests pass.

## Not complete / release blockers

- Production Authenticode signing: no organization-issued code-signing certificate/private key was configured. Current EXEs are unsigned development artifacts.
- The offline Robist trust-root ceremony is not implemented; first trust still uses the explicit SHA-256 fingerprint ceremony.
- Physical installation and service start/stop/recovery on the GPU PC and work laptop have not been performed.
- The direct LAN mTLS and relay paths still need a real three-PC network acceptance run, firewall/mDNS validation, sleep/resume and main-node restart testing.
- Phase 4A telemetry has automated coverage but has not yet been validated on the two physical secondary PCs.
- Phase 4B remote file operations and Phase 4C controlled read-only execution are implemented in code; physical secondary-PC LAN/relay acceptance remains pending. Phase 4C verifies a no-capability, Low-integrity AppContainer token, denies workspace writes and service-state reads, blocks loopback networking, bounds output and supports cancellation. Writable execution remains disabled until isolated workspace staging/writeback is implemented. The installed service-token ancestry, descendant-process termination, expiry/revocation during a live job and independent Windows security review still require acceptance. Mutating pytest, desktop/process control and GPU workload execution are not enabled.
- Phase 4D remains incomplete: coordinator-owned session-scoped VRAM reservations with TTL/release are implemented, but no approved ComfyUI workflow registry, signed submit/progress/cancel protocol, bounded artifact retrieval or physical GPU-worker acceptance exists.
- No signed update/rollback, certificate renewal or unattended re-pair workflow.
- No full security acceptance suite or independent review.

## Validation

- Full suite after GPU reservation increment: 56 tests passed; 1 skipped because symlink creation is unavailable in this environment.
- Python compilation passed for the fleet coordinator, transport, server, agent, execution and GPU scheduler modules.
- git diff --check passed.
- MCP server import verified the GPU tools `select_gpu_node`, `reserve_gpu_node`, `release_gpu_reservation` and `list_gpu_reservations` are registered (42 tools total).
- TLS 1.3 integration verified file-task dispatch followed by signed execution-task dispatch and worker-signed result acceptance over the existing mTLS channel.
- Windows AppContainer tests verified AppContainer token state, zero capabilities, Low integrity, loopback network denial, service-state read denial, workspace ACL modification denial, 64 KiB output ceiling, cancellation and cleanup.
- The PyInstaller archive was inspected to verify the execution runtime and dispatch modules are packaged and the diagnostic probe is excluded.

## Build artifacts

Existing development artifacts:
- `dist/RobistNodeAgent.exe`
- `dist/RobistNodeSetup.exe`
- `dist/build-info.json`

**Rebuilt for Phase 4C on 2026-12-31:** `RobistNodeAgent.exe` (18,485,423 bytes) and `RobistNodeSetup.exe` (34,957,869 bytes). Agent SHA-256: `2BDE31A9E96396D8D5B8490C8113A75EC996C4061A83CA0BDB91B12304334886`. Installer SHA-256: `F2CB57D98E3BD5C0BCC082DF2EDFA77C8B1F6D8F918FB89EB4E57D320F4D6549`. `dist/build-info.json` records both hashes and `unsigned-development-build`. The packaged agent archive contains `node_agent.appcontainer_runtime`, `node_agent.execution` and `node_agent.execution_dispatch`, and excludes the diagnostic AppContainer probe. The service CLI usage was smoke-tested. Do not treat these as production-trusted installers until Authenticode signing and physical worker acceptance are complete.

## Security boundary

Discovery never authorizes a node. A worker becomes Online only after authenticated mTLS or a signed relay heartbeat accepted by the main coordinator. Telemetry, file-operation results and remote execution results are signed by the worker identity and validated by the coordinator before storage. Enrollment approval grants identity/connectivity only; remote file access and executable invocation each require separate active session-scoped grants backed by a main-side workspace approval. The main PC remains authoritative for trust, policy, cancellation and revocation. Phase 4C execution is read-only and isolated in a no-capability Low-integrity AppContainer; the service remains LocalSystem and installed-service token ancestry still requires independent review.

See `AGENT-fleet-phase4a-telemetry.md`, `AGENT-fleet-phase4b-remote-file-ops.md`, `AGENT-fleet-phase4c-security-gate.md`, `AGENT-fleet-phase4c-controlled-execution.md`, `AGENT-fleet-phase4d-gpu-scheduling.md`, `AGENT-fleet-phase2-packaging-phase3-transport.md`, `AGENT-fleet-phase2-enrollment.md`, `node_agent/README.md` and `docs/MULTI_NODE_FLEET_ARCHITECTURE.md`.
