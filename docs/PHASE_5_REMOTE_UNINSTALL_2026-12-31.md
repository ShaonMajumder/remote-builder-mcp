# Phase 5 Remote Uninstall — 2026-12-31

**Repository:** `E:\localAI\agents\mcp_tools\remote-builder-mcp`
**Status:** Implemented in code; physical installed-worker acceptance pending.

**Commits:** `3e8e8f5` (`feat(fleet): add coordinator-authorized remote uninstall`); `4d5a42e` (`fix(fleet): protect remote uninstall helper staging`).

## Scope delivered

- Added MCP tool `uninstall_fleet_node(node_id, confirmation)`; destructive action requires exact `UNINSTALL`.
- Remote uninstall reuses the coordinator's worker-only revocation cascade first: certificate/grants/jobs/reservations are revoked/cancelled before a remote command can be delivered.
- Added durable `fleet_node_control_requests` records. Authenticated heartbeats receive a coordinator-signed command bound to the worker node ID and current heartbeat nonce. The same request is re-offered with a fresh nonce binding on later heartbeats to cover a lost response. LAN and HTTPS relay use the same response envelope.
- Offline workers remain revoked; the request is held until the worker reconnects and proves possession of its registered identity. The coordinator records command sends, not confirmed cleanup completion: after deleting its identity, the worker has no credential for a final completion acknowledgement.
- Worker verifies the signed command, cancels active execution and ComfyUI work, persists its revoked marker, stages a separate cleanup helper in a dedicated ProgramData directory protected by SYSTEM/Administrators-only ACLs, then exits. The worker applies the ACL to both the staging directory and copied helper before launching PowerShell.
- Added `node_agent/remote_uninstall.ps1`; it disables SCM recovery, stops/deletes the service, waits for the agent process to exit, and removes Program Files, ProgramData identity state and per-user LocalAppData agent state.
- Bundled the helper in `RobistNodeSetup.exe` and installs it beside the worker executable. Coordinator audit history is retained.

## Safety boundaries

- Remote uninstall is a main-PC initiated destructive operation and requires explicit MCP confirmation.
- No arbitrary command or script is accepted from the worker. The only action is the fixed packaged helper launched after coordinator signature verification.
- The node is revoked before command delivery. An offline node cannot be remotely uninstalled until it reconnects, but it cannot receive new work.
- Application credential-file deletion is not forensic media sanitization.
- If the helper is missing or cannot launch, the worker remains revoked and requires local cleanup; it does not resume execution.
- Physical validation is still required for SCM recovery suppression, service stop/delete, process exit, filesystem cleanup, and post-uninstall behavior.

## Validation

- Added `tests/test_remote_uninstall.py` for coordinator queue/signature delivery, worker validation, active-work cancellation and helper staging.
- Focused remote-uninstall tests: **5 passed**; fleet-security/drain regressions also passed in full discovery.
- Final full unittest discovery: **86 passed, 1 skipped** (symlink creation unavailable).
- Python compilation passed for the modified coordinator and worker modules.
- PowerShell parser validation passed for the remote-uninstall helper and build script.
- PyInstaller produced `RobistNodeAgent.exe`, `RobistNodeSetup.exe` and `RobistNodeAgent-1.2.5-update.zip`.
- PyInstaller archive inspection confirmed `remote_uninstall.ps1` is embedded in the setup executable.
- The build is unsigned because no organization Authenticode certificate is configured.
- Physical execution of the helper and service teardown on a separately installed secondary PC remain unverified.

## Remaining Phase 5 gates

- Physical remote uninstall and offline delivery acceptance on a separately installed worker.
- Certificate renewal/rotation and recovery of non-revoked damaged/expired identities.
- Dashboard update progress, diagnostics and secret-scrubbed support bundle.
- Production Authenticode signing and independent security review.
