# Agent Development Record

## 2026-12-30 — Automatic Cloudflare Tunnel dependency installation

### Request
When cloudflared.exe is unavailable on Windows, automatically install it with winget install --id Cloudflare.cloudflared, then commit and push.

### Changes
- Updated scripts/run-tunnel.bat to resolve cloudflared from the project-local bin folder, common Program Files locations, the WinGet links directory, or PATH.
- If no executable is found, the launcher checks for winget.exe and installs the exact Cloudflare.cloudflared package with source/package agreement flags.
- After installation, the launcher resolves the executable again and exits with a clear diagnostic if it still cannot be found.
- Preserved the existing .env tunnel-token loading and timestamped logging behavior.
- Documented the bootstrap behavior in README.md and RELEASE_NOTES.md.

### Verification
- Reviewed the launcher and documentation changes.
- Talisman availability and Git hook configuration are checked during the commit workflow.
- A live winget installation / tunnel connection is not run as part of this code change because it would modify the workstation and start a persistent tunnel.


## 2026-12-31 -- Multi-node fleet architecture documentation

### Request
Document a future multi-computer node fleet for Remote Builder MCP before implementation. The main node is DESKTOP-G0A9G70 (main-node) with Cloudflare Tunnel; additional machines are DESKTOP-B17NF50 (gpu-node) and DESKTOP-RU4STFC (work-laptop). Include LAN auto-discovery, stable node identities and nicknames, security, self-recovery, tray dashboard integration, node installer/download flow, MCP connection, and operator instructions.

### Changes
- Added docs/MULTI_NODE_FLEET_ARCHITECTURE.md with the proposed hub-and-spoke control plane, outbound-only agent connections, LAN-first / Cloudflare-relay fallback, device identity and explicit pairing, mTLS, per-node least-privilege policy, state machine and recovery behavior, Nodes dashboard tab, signed installer/update flow, MCP tool proposal, SQLite data model, failure handling, phased implementation plan, acceptance criteria, and operator guide.
- Added a link to the architecture proposal in README.md and an Unreleased documentation entry in RELEASE_NOTES.md.

### Scope and verification
- Documentation only. No node agent, discovery service, pairing endpoint, database migration, MCP tool, dashboard tab, installer, or download page was implemented.
- Verified the architecture document exists under docs/ and checked repository status.
- No commit or push was performed; the repository README reserves release pushes for explicit requests.

## 2026-12-31 -- Windows-aware open_app application resolution

### Request
Improve open_app after the whatsapp friendly-name launch failed. Support Windows application discovery and activation, update README and demo notes, verify, commit, and push while handling Talisman.

### Changes
- Replaced Windows PATH-only fallback with ordered resolution for explicit paths, PATH / execution aliases, registered URI protocols, Start Apps (including Microsoft Store / AppX AUMIDs), and exact-name user/common Start Menu shortcuts.
- Added structured launch metadata: launch_method, resolved_executable, app_id, and clear resolution/launch errors.
- Passes target and arguments to PowerShell as Base64-encoded JSON rather than interpolating user-provided values into PowerShell source.
- Preserved write-approved workspace gating, write-lock behavior, denylist checks, and audit logging; audit details now include the selected launch method.
- Documented supported resolution methods, examples, limitations, diagnostics, and the WhatsApp demo in README.md and RELEASE_NOTES.md.

### Verification
- Confirmed this workstation registers WhatsApp in Get-StartApps as WhatsApp with AUMID 5319275A.WhatsAppDesktop_cv1g1gvanyjgm!App.
- Python syntax validation and all 3 focused launcher tests passed. The new Windows resolver also launched WhatsApp through AppX with the expected AUMID and return code 0. Talisman pre-commit scan and staged whitespace checks passed.
- Talisman is installed at C:\Users\HP\.talisman\bin\talisman_windows_amd64.exe (v1.37.0) and the repository pre-commit hook invokes it.

## 2026-12-31 -- Zero-friction multi-node fleet UX and mutual identity architecture

### Request
Reorganize `docs/MULTI_NODE_FLEET_ARCHITECTURE.md` around the actual user experience: keep the main PC's existing `start.bat`; add a secondary PC by double-clicking one `RobistNodeSetup.exe`; approve it once in the main Nodes dashboard; then have the agent run and recover automatically. Make anti-impersonation and the separate coordinator identity / Node CA trust model mandatory.

### Changes
- Rewrote the architecture document with the install-pair-done journey as its primary design requirement.
- Defined the main-PC startup contract, personalized short-lived enrollment invitation, signed secondary installer, automatic LAN discovery and authenticated relay fallback, one-time approval, Windows background service, daily operation, updates, revocation and uninstall.
- Clarified that secondary PCs run lightweight agents, not MCP servers; the main MCP endpoint remains the only client connection.
- Added a unified Nodes dashboard experience and user-visible recovery states.
- Made mutual identity authentication mandatory: installer-pinned Robist trust root, coordinator identity certificate/key, separate main Node CA key/certificate, locally generated worker keys, X.509 client certificates, TLS 1.3 mTLS, registry-backed authorization, relay-service separation, key protection, rotation, revocation and security acceptance tests.
- Reorganized the backend architecture, data model, implementation phases, acceptance criteria and operator demo around the user journey.

### Scope and verification
- Documentation only. No runtime agent, installer, certificate authority, network service, dashboard feature, MCP tool or database migration was implemented.
- Verified the architecture document was written successfully (42,487 bytes). Further repository checks are recorded with this change.


## 2026-12-31 — Multi-node fleet Phase 4D GPU reservations

### Request
Resume implementation from `docs/MULTI_NODE_FLEET_ARCHITECTURE.md`, continue unfinished work, and update the architecture/status documentation.

### Changes
- Added atomic coordinator-owned VRAM reservations with session ownership, bounded TTL, automatic expiry, explicit release/listing and audit events.
- Added MCP tools `reserve_gpu_node`, `release_gpu_reservation` and `list_gpu_reservations`; retained fresh-telemetry `select_gpu_node`.
- Updated the architecture and fleet status documents. ComfyUI workflow lifecycle and bounded artifact retrieval remain unfinished.

### Verification
- Focused scheduler tests: 8 passed.
- Full suite: 56 passed, 1 skipped (symlink creation unavailable).
- Python compilation and MCP registration checks passed (42 tools).

## 2026-12-31 — Multi-node fleet Phase 4D ComfyUI workload lifecycle

### Request
Continue Phase 4D after GPU-node selection and VRAM reservations: implement approved ComfyUI workflow templates, signed job dispatch/progress/cancellation, bounded artifact retrieval, tests, documentation and commit.

### Changes
- Added `src/remote_builder_mcp/fleet_comfyui.py` for session-owned approved templates, strict built-in node/input allowlisting, declared parameter bindings, reservation-backed job queueing, signed task envelopes, signed progress/result validation, cancellation, expiry, template revocation, artifact verification and job retrieval.
- Added `node_agent/comfyui_dispatch.py` and integrated `ComfyUIRunner` into both LAN and HTTPS-relay heartbeats. The worker talks only to local ComfyUI at `127.0.0.1:8188`, verifies coordinator signatures, polls jobs, handles cancellation, and returns worker-signed bounded artifacts.
- Added MCP tools for template registration/list/revocation and workflow submission/status/cancellation.
- Hardened result validation for image magic bytes, MIME, size, SHA-256 and filenames; tightened output filename/subfolder validation; fixed reservation release on queued-job expiry; aligned the job expiry and execution timeout.
- Updated `docs/MULTI_NODE_FLEET_ARCHITECTURE.md` with the Phase 4D lifecycle, trust boundaries, limits, MCP tools, operational constraints and remaining physical acceptance gates.
- Added `docs/PHASE_4D_COMFYUI_IMPLEMENTATION_2026-12-31.md` as the increment-specific implementation and verification report.

### Verification
- Focused ComfyUI tests: 9 passed.
- Full unittest discovery: 65 tests passed, 1 skipped (symlink creation unavailable).
- Python compilation passed for all modified/new Python modules.
- `pytest` is not installed in the project virtual environment; the repository's unittest suite was used.
- Real ComfyUI GPU smoke test and physical LAN/relay worker acceptance remain pending.

### Commit
- Committed as `bf008aa` (`feat(fleet): add signed ComfyUI workflow dispatch`).
- Not pushed; do not push unless explicitly requested.

## 2026-12-31 — Fail-closed handling for damaged worker DPAPI identity

### Request
Continue Phase 5 identity lifecycle work from `docs/MULTI_NODE_FLEET_ARCHITECTURE.md` and keep the architecture status accurate.

### Changes
- Hardened `node_agent.enroll._load_device_key`: if an existing DPAPI-protected device key cannot be decrypted, or does not contain a valid 32-byte Ed25519 private key, enrollment now raises a clear `EnrollmentError` instead of silently creating/replacing a key.
- Preserves the original `device-key.dpapi` blob and existing node ID. New-key creation is only performed when no existing key file is present; temporary protected-key files are cleaned up on failure.
- The error directs the operator to restore the original Windows profile/DPAPI context or have the main-PC operator revoke the worker and use the existing approved fresh-pairing flow. This is fail-closed detection, not automated identity repair.
- Added regression tests for DPAPI decryption failure, invalid unprotected key length and preservation of the original identity files.
- Updated `node_agent/README.md` and `docs/MULTI_NODE_FLEET_ARCHITECTURE.md`; device-key/Node-CA rotation and dashboard-guided recovery remain explicitly pending.

### Verification
- Focused identity lifecycle tests: **5 passed**.
- Full unittest discovery: **94 passed, 1 skipped** (symlink creation unavailable).
- Python compilation passed for `node_agent/enroll.py` and `tests/test_node_identity_lifecycle.py`.
- `git diff --check` and the Talisman pre-commit scan passed.
- Committed as `1991fb5` (`fix(fleet): fail closed on damaged worker identity`).

### Remaining Phase 5 / Phase 6 work
- Implement coordinated device-key rotation with old-key proof, pending-key certificate staging and promotion only after new-key proof.
- Implement dashboard-guided recovery when DPAPI key material is unavailable; retain explicit main-PC authorization and never silently re-enroll.
- Node CA rotation, dashboard diagnostics/support bundle, physical multi-PC acceptance, production Authenticode signing and independent security review remain pending.

## 2026-12-31 — Multi-node fleet Phase 5 worker revocation cascade

### Request
Check whether `docs/MULTI_NODE_FLEET_ARCHITECTURE.md` is fully implemented. Resume unfinished work and update the architecture document after implementation.

### Changes
- Implemented transactional worker revocation in `fleet_security.revoke_node`: revoke node trust/status and client credentials; revoke remote workspace and execution grants; cancel coordinator-tracked file, execution and ComfyUI jobs; release all active GPU reservations for the worker; record cancellation/release counts in the audit event.
- Added MCP action `revoke_fleet_node`, requiring exact destructive confirmation `REVOKE`; the main coordinator cannot be revoked and repeat revocation is rejected.
- Added `tests/test_fleet_node_revocation.py` for cascade behavior, main-node protection and repeat-revoke handling.
- Updated `docs/MULTI_NODE_FLEET_ARCHITECTURE.md` to correct stale Phase 4D status and accurately mark Phase 5 partial. Documented the revocation behavior and the limitation that an already-running worker process/ComfyUI prompt is not yet stopped by an authenticated remote drain command.
- Updated the architecture's uninstall description: the current installer removes the service and Program Files app directory but does not yet securely clean ProgramData identity material.
- Added `docs/PHASE_5_NODE_REVOCATION_2026-12-31.md` as the increment-specific implementation and verification report.

### Verification
- Python compilation passed for modified coordinator files and the new test.
- Focused revocation tests: 3 passed.
- Full unittest discovery: 68 passed, 1 skipped (symlink creation unavailable).
- MCP registration check: 49 tools, including `revoke_fleet_node`.

### Remaining Phase 5 / Phase 6 work
- Signed update manifests/packages, staged rollout, active-job drain, atomic installation, health check and rollback.
- Signed remote revocation/drain delivery to terminate active work, secure re-pair/certificate renewal, and ProgramData credential cleanup.
- Dashboard diagnostics/support bundles, physical multi-PC acceptance and full security/resilience acceptance.

### Commit
- Committed as `4464033` (`feat(fleet): cascade worker revocation across grants and jobs`).
- Not pushed; do not push unless explicitly requested.

## 2026-12-31 — Phase 5 signed remote drain and agent updates

### Changes
- Added a coordinator-signed final heartbeat response for revoked workers. The response is bound to the worker ID and heartbeat nonce, and does not accept telemetry/results or dispatch work. The worker verifies the command, cancels active AppContainer and ComfyUI work, persists local revoked state to prevent service-recovery reconnect loops, then exits its agent loop.
- Added coordinator-side signed update releases in `fleet_updates.py`, persisted with target worker IDs, semantic version, HTTPS package URL, SHA-256, byte size and coordinator Ed25519 signature.
- Added MCP tools `publish_fleet_agent_update` and `revoke_fleet_agent_update` (release revocation requires `confirmation="REVOKE"`). Release versions are monotonic; only explicitly targeted idle workers receive offers.
- Added worker update verification and staging in `node_agent/update_manager.py`: manifest signature, target, HTTPS-only redirect policy, package size/hash, single-file ZIP structure and PE header checks.
- Added `node_agent/apply_update.ps1` and installer/build integration. The helper stages on the install volume, backs up the current executable/version, restarts the service, waits for a fresh authenticated-heartbeat marker and restores the previous version on failed health confirmation.
- Workers report failed release IDs through signed heartbeats; the coordinator suppresses repeat offers to that worker so it can resume normal job dispatch.
- Fixed a cancellation poll race in `appcontainer_runtime.py`: a stop event already set before a process poll now wins over a same-interval process exit.
- Updated `docs/MULTI_NODE_FLEET_ARCHITECTURE.md`, `node_agent/README.md`, and added `docs/PHASE_5_SIGNED_DRAIN_UPDATES_2026-12-31.md` as the increment-specific report. A follow-up documentation review aligned the Phase 5 verification section with the final 81-test result, recorded revoked-identity re-pair and local uninstall cleanup behavior/limitations, and clarified that remote uninstall remains unimplemented.

### Verification
- Focused fleet security/update/drain tests: 22 passed.
- Full unittest discovery before identity lifecycle work: 78 passed, 1 skipped. Final full unittest discovery: **81 passed, 1 skipped** (symlink creation unavailable).
- Added `tests/test_node_identity_lifecycle.py`; focused lifecycle/drain/update tests: 12 passed.
- Rebuilt worker and setup executables plus versioned update ZIP. ZIP contains only `RobistNodeAgent.exe`; PE header validated. Build is unsigned because no organization Authenticode certificate is configured.
- Python compilation passed for modified/new coordinator and worker modules.
- PowerShell parser accepted `node_agent/apply_update.ps1`.
- Windows PyInstaller build completed for `RobistNodeAgent.exe`, `RobistNodeSetup.exe` and `RobistNodeAgent-1.2.3-update.zip`; ZIP contains exactly `RobistNodeAgent.exe`, and build-info records its SHA-256 and size.
- Build is an unsigned development build because no organization Authenticode certificate was configured. Live service replacement/rollback on a physical secondary worker remains unverified.

### Remaining Phase 5 / Phase 6 work
- Fresh-identity re-pair after signed revocation: installer retires the revoked LocalAppData/ProgramData identity state; the next enrollment generates a new device key and node ID and requires a new invitation/approval.
- Uninstall removes both application identity directories (LocalAppData and ProgramData) plus Program Files after service removal. This is app-level file cleanup, not forensic sanitization and not coordinator-side revocation; revoke centrally first.
- Certificate renewal/rotation and dashboard-guided recovery for non-revoked damaged/expired identities.
- Dashboard update progress/logs, diagnostics and secret-scrubbed support bundles.
- Physical multi-PC LAN/relay and live update/rollback acceptance, production Authenticode signing and independent security review.

### Commit
- Committed as `35f32b3` (`feat(fleet): add signed worker drain and update lifecycle`).
- Follow-up architecture status/acceptance correction committed as `14aab21` (`docs(fleet): align Phase 5 status and acceptance gates`).
- Remote-vs-local uninstall status clarification committed as `9ee9768` (`docs(fleet): clarify local and remote uninstall status`).
- Not pushed; do not push unless explicitly requested.

## 2026-12-31 — Phase 5 coordinator-authorized remote uninstall

### Request
Continue implementing `docs/MULTI_NODE_FLEET_ARCHITECTURE.md`; implement the next incomplete Phase 5 milestone and update the architecture document.

### Changes
- Added MCP tool `uninstall_fleet_node(node_id, confirmation)`; it requires exact `UNINSTALL`, revokes the worker and its credentials/grants/jobs/reservations first, then queues a durable remote-uninstall request.
- Added `fleet_node_control_requests` to persist the remote-uninstall request. Each authenticated heartbeat re-offers a coordinator-signed `remote_uninstall` command bound to the node ID and current heartbeat nonce, so a lost response can be retried. The LAN and HTTPS-relay paths share the same signed acknowledgement.
- Worker validates the coordinator-signed command, cancels active AppContainer/ComfyUI work, persists revoked state, stages the cleanup helper in a dedicated ProgramData directory protected by SYSTEM/Administrators-only ACLs and exits.
- Added `node_agent/remote_uninstall.ps1`: disables SCM recovery, stops/deletes the Windows service, waits for the worker process to exit, and removes Program Files, ProgramData and per-user LocalAppData agent state. Coordinator audit history remains on the main PC.
- Bundled the helper in `RobistNodeSetup.exe` and installs it alongside the worker. Offline workers remain revoked and receive the command only after reconnecting; remote uninstall cannot reach a disconnected PC. The coordinator tracks command sends, not confirmed cleanup completion, because the worker has no credential after identity deletion.
- Added `tests/test_remote_uninstall.py` for command queueing/signature delivery, worker-side validation, cancellation, helper staging and invalid target rejection.
- Updated `docs/MULTI_NODE_FLEET_ARCHITECTURE.md`, `node_agent/README.md`, and added `docs/PHASE_5_REMOTE_UNINSTALL_2026-12-31.md`.

### Verification
- Focused remote-uninstall tests: **5 passed**; fleet-security/drain regressions passed in full discovery.
- Full unittest discovery: **86 passed, 1 skipped** (symlink creation unavailable).
- Python compilation passed.
- PowerShell parser validation passed for `remote_uninstall.ps1` and `build-fleet-agent.ps1`.
- PyInstaller built `RobistNodeAgent.exe`, `RobistNodeSetup.exe`, and `RobistNodeAgent-1.2.5-update.zip`. Setup archive inspection confirmed `remote_uninstall.ps1` is embedded. Remote-uninstall helper staging now applies explicit SYSTEM/Administrators-only ACLs to the staging directory and copied helper.
- Build remains unsigned because no organization Authenticode certificate is configured. Physical execution of the cleanup helper and SCM teardown on a separately installed secondary PC remain unverified.

### Remaining Phase 5 / Phase 6 work
- Certificate renewal/rotation and dashboard-guided recovery for non-revoked damaged/expired identities.
- Dashboard update progress/logs, diagnostics and a secret-scrubbed support bundle.
- Physical remote uninstall, live update rollback, LAN/relay and multi-PC acceptance.
- Production Authenticode signing and independent security/resilience review.

### Commit
- Committed as `3e8e8f5` (`feat(fleet): add coordinator-authorized remote uninstall`).
- Follow-up ACL hardening committed as `4d5a42e` (`fix(fleet): protect remote uninstall helper staging`).
- Architecture cleanup-boundary clarification committed as `d9b9a15` (`docs(fleet): clarify remote uninstall cleanup boundary`).
- Not pushed; do not push unless explicitly requested.

## 2026-12-31 — Phase 5 worker certificate renewal and expired-certificate recovery

### Request
Resume implementing the next incomplete milestone in docs/MULTI_NODE_FLEET_ARCHITECTURE.md and update the architecture document.

### Changes
- Added a coordinator renewal path when a worker certificate has 30 days or less remaining. New certificates are valid for 90 days and retain the approved device public key and node ID.
- Added pending-certificate schema fields and migration. Renewal is two-phase: coordinator retains the current credential, re-offers the same pending certificate after lost responses, and promotes it only after a signed heartbeat proves the worker has installed/presented the new certificate.
- The coordinator-signed heartbeat acknowledgement carries the renewal envelope. Worker verifies the coordinator signature (at the heartbeat boundary), Node CA certificate signature, issuer, serial, node URI, client-auth EKU, public-key fingerprint and validity bounds.
- Worker writes renewal metadata atomically and replaces the certificate file atomically, then closes/restarts its heartbeat session using the renewed credential.
- Added expired-certificate recovery over HTTPS relay only. The exact still-registered expired certificate plus fresh device-key proof can request renewal. That recovery response contains no accepted telemetry/results and dispatches no work; it does not mark the node online. LAN mTLS remains unavailable for expired credentials, so normal LAN-first worker behavior falls back to relay.
- Revoked workers are not renewed and continue to receive only signed drain/uninstall control responses.
- Added certificate-renewal coverage to tests/test_fleet_security.py and created docs/PHASE_5_CERTIFICATE_RENEWAL_2026-12-31.md. Updated docs/MULTI_NODE_FLEET_ARCHITECTURE.md and node_agent/README.md.

### Verification
- Focused certificate-renewal tests: **6 passed**.
- Full unittest discovery: **92 passed, 1 skipped** (symlink creation unavailable).
- Python compilation passed for coordinator, worker and updated fleet security tests.
- PyInstaller build version **1.2.6** completed. Setup archive inspection confirmed `apply_update.ps1` and `remote_uninstall.ps1` are embedded; update ZIP contains only `RobistNodeAgent.exe`. Build remains unsigned because no organization Authenticode certificate is configured.
- Lost-response retry and promotion-on-new-certificate presentation are covered by tests.
- Physical installed-service renewal/recovery, device-key rotation, Node CA rotation and damaged DPAPI-key recovery remain outstanding.

### Remaining Phase 5 / Phase 6 work
- Device-key/Node-CA rotation and recovery from damaged DPAPI key material or corrupted identity state.
- Dashboard certificate expiry, update progress, diagnostics and secret-scrubbed support bundle.
- Physical uninstall/update rollback/renewal acceptance across the main PC, GPU PC and work laptop.
- Production Authenticode signing and independent security/resilience review.

### Commit
- Committed as `c7cd7b0` (`feat(fleet): renew worker certificates safely`).
- Not pushed; do not push unless explicitly requested.

## 2026-12-31 — Phase 5 worker certificate lifecycle dashboard visibility

### Request
Resume the multi-node fleet implementation, keep the architecture document current, and maintain an agent record for each development increment.

### Changes
- Added `fleet_security.get_node_credential_status`, returning only non-secret certificate lifecycle metadata (missing/valid/expiring/expired/revoked, days remaining and pending renewal state).
- Updated the Nodes dashboard selected-node details to show worker certificate expiry and staged-renewal status without exposing certificate PEM or private key material.
- Added regression coverage for valid, expiring, pending-renewal and revoked states.
- Updated `docs/MULTI_NODE_FLEET_ARCHITECTURE.md` and added `docs/PHASE_5_CERTIFICATE_LIFECYCLE_DASHBOARD_2026-12-31.md`.

### Verification
- Focused regression: **1 passed**.
- Python compilation passed for `fleet_security.py`, `tray_dashboard.py` and `test_fleet_security.py`.
- Full unittest discovery: **95 passed, 1 skipped** (symlink creation unavailable).
- Python compilation passed for the changed coordinator, dashboard and test modules; `git diff --check` passed.

### Remaining
- Coordinated device-key rotation, Node CA rotation and damaged-DPAPI recovery remain unimplemented.
- Physical three-PC acceptance, production Authenticode signing and independent security review remain release gates.

### Commit
- Pending full-suite verification and commit.

## 2026-12-31 — Phase 5 device-key rotation requirements audit

### Request
Review `docs/MULTI_NODE_FLEET_ARCHITECTURE.md` against the current implementation to identify the actual remaining work and define the next implementation priority without conflating certificate renewal with device-key rotation.

### Findings
- Existing worker certificate renewal issues a replacement X.509 certificate for the same registered Ed25519 device key. It is not device-key rotation.
- Current worker heartbeat authentication accepts only the registered device public key; no pending device-key state or dual old/new proof protocol exists.
- Worker enrollment fails closed when DPAPI cannot decrypt an existing device key, preserving the key blob and node ID. That is safe behavior, not a dashboard-guided recovery workflow.
- Node CA rollover is a separate missing trust-chain migration and must not be bundled into worker key rotation.
- Dashboard certificate lifecycle visibility exists, but update progress/logs, actionable identity diagnostics and a secret-scrubbed support bundle remain incomplete.

### Documentation changes
- Added an explicit device-key rotation state machine: coordinator request, local pending-key generation, dual proof, pending certificate issuance, worker validation/staging, proof-only commit heartbeat, coordinator promotion and retry-safe worker promotion.
- Defined fail-closed, revocation, expiry, replay, lost-response and DPAPI failure rules.
- Added automated acceptance criteria for dual proof, pre-promotion safety, idempotent retries, LAN/relay parity and DPAPI preservation.
- Separated Node CA dual-trust rollover, damaged-identity recovery and dashboard diagnostics into distinct Phase 5 deliverables.
- Updated the phase summary and implementation boundary to keep all of these items marked pending.

### Verification
- Documentation reviewed against `fleet_security.verify_worker_heartbeat`, worker heartbeat paths and `node_agent.enroll._load_device_key`.
- No runtime code changed in this documentation audit; no test result is being claimed for the proposed rotation protocol.

### Commit
- Pending diff review and commit.

## 2026-12-31 — Coordinated worker device-key rotation

### Request
Check `docs/MULTI_NODE_FLEET_ARCHITECTURE.md` against the implementation, finish outstanding coordinated worker device-key rotation, preserve signed revocation drain behavior, complete security verification, update the architecture document and commit the implementation.

### Changes
- Implemented coordinator-owned, expiring single-use rotation requests and persistent lifecycle records in `fleet_device_key_rotations`; added pending public-key/certificate metadata to `fleet_node_credentials` with migration support.
- Added MCP operations `request_fleet_device_key_rotation`, `get_fleet_device_key_rotation_status` and `cancel_fleet_device_key_rotation`, with explicit destructive-action confirmations.
- Added old/new Ed25519 dual proof bound to node, rotation, challenge and both key fingerprints. The coordinator issues a pending certificate under the existing Node CA but retains the active identity until a new-key proof-only heartbeat succeeds.
- Added worker-side pending Ed25519 identity generation, DPAPI protection, certificate-chain/SAN/EKU/key/serial/validity verification, staged persistence, restart recovery and atomic local promotion after the coordinator-signed commit acknowledgement.
- Made coordinator promotion transactional and commit retries idempotent after a lost acknowledgement. LAN mTLS and HTTPS relay use the same signed state machine; rotation control heartbeats do not accept telemetry, results or task dispatch.
- Added cancellation, expiry and pending-DPAPI recovery behavior. A worker that cannot load the staged DPAPI key falls back to the still-active identity and sends a signed abort; private keys remain worker-local.
- Fixed revoked-during-rotation handling: revocation cancels active rotation state, suppresses proof/abort/commit processing, and still returns the coordinator-signed drain/uninstall command to the authenticated worker. No pending identity can be promoted after revocation.
- Hardened rotation eligibility: certificate renewal must not be pending, active certificate must have more than 30 days remaining, and worker-side staged certificate/commit-window validity is bounded. Rotation control messages are rejected if mixed with telemetry, results, active-job identifiers or update/version metadata.
- Updated `docs/MULTI_NODE_FLEET_ARCHITECTURE.md` to mark device-key rotation implemented and separate remaining Node CA rollover, damaged-DPAPI recovery, dashboard diagnostics and physical acceptance.

### Verification
- Python compilation passed for `fleet_security.py`, `fleet_transport.py`, `server.py`, `node_agent/agent.py`, `test_fleet_security.py` and `test_fleet_transport.py`.
- Full unittest discovery: **102 passed, 1 skipped** (symlink creation unavailable).
- Coverage includes dual proof/tamper rejection, certificate binding, fresh-certificate/no-pending-renewal eligibility, old-key retention until commit, idempotent commit retry, LAN TLS 1.3 promotion, relay lifecycle, expiry/cancellation, pending-DPAPI failure, proof-only control enforcement and signed drain delivery during revocation.
- Physical installed-worker LAN/relay acceptance, production Authenticode signing, Node CA rollover and independent security review remain release gates.

### Commit
- Committed as `feat(fleet): coordinate worker device-key rotation`; not pushed.


## 2026-12-31 — Multi-node fleet remaining-work roadmap

### Request
Identify what remains to complete in `docs/MULTI_NODE_FLEET_ARCHITECTURE.md` after coordinated worker device-key rotation, and document an actionable, prioritized completion plan.

### Documentation changes
- Added a prioritized P0/P1/P2 completion roadmap with explicit exit criteria.
- P0: separate Node CA dual-trust rollover; physical three-PC LAN/relay/GPU acceptance; installed-service update/rollback, certificate lifecycle, rotation and remote-uninstall acceptance; production Authenticode signing and per-invitation installer bootstrap.
- P1: dashboard-guided damaged-DPAPI/identity recovery; update progress and sanitized diagnostics/support bundle; operational backup/restore, incident-response and maintenance runbooks.
- P2: threat-model and negative security testing, independent security review, and evidence-based release sign-off.
- Clarified that implemented device-key rotation, worker certificate renewal, signed drain/uninstall delivery and certificate lifecycle visibility should not be reimplemented absent regressions.
- Identified Node CA rollover as the next engineering milestone, with physical acceptance scheduled in parallel. The document explicitly states that automated tests/build success alone do not establish production readiness.

### Verification
- Reviewed the inserted roadmap in context with the current Phase 5 implementation and release-boundary statements.
- Documentation-only change; no runtime code or test result changed.

### Commit
- Pending diff review and commit.
