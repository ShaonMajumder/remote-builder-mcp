# Phase 5 — Signed Remote Drain and Agent Update/Rollback

**Date:** 2026-12-31
**Status:** Implemented in code; physical worker acceptance pending

## Signed remote revocation/drain

- Coordinator revocation still invalidates the worker certificate and all grants, cancels coordinator-tracked jobs, and releases GPU reservations.
- A revoked worker's registered certificate is accepted only for one final proof-of-possession heartbeat. The coordinator verifies the worker signature and nonce, then returns a coordinator-identity-signed acknowledgement with `status=revoked` and a drain command bound to the node ID and heartbeat nonce.
- The revoked-heartbeat branch does not mark the node online, persist telemetry/results, or dispatch any task.
- The worker verifies the coordinator signature and command binding, requests cancellation of active AppContainer execution and ComfyUI work, persists its local revoked state after verifying the coordinator-signed command, preventing service-recovery reconnect loops, then exits its service loop. Workers from earlier agent builds need a one-time reinstall of the latest setup to bootstrap agent-version reporting and the updater helper.
- Offline workers receive the command only after reconnecting. No remote command can be delivered while the worker is disconnected.

## Signed update and rollback

- `fleet_updates.py` persists coordinator-signed release manifests and explicit target-node lists. Publishing validates semantic version, HTTPS URL, package SHA-256/size and active worker targets. Versions are monotonic; release revocation requires explicit confirmation.
- The worker includes its version in signed heartbeats. Update offers are sent only to target workers and only when they have no active execution/ComfyUI job. While offering an update, the coordinator does not dispatch new file/execution/ComfyUI work to that worker.
- `update_manager.py` verifies the coordinator Ed25519 signature, manifest protocol, target node, HTTPS URL and no-downgrade redirects, package size and SHA-256. The archive must contain exactly `RobistNodeAgent.exe`; the extracted file is size-limited and checked for the Windows PE `MZ` header.
- The worker launches `apply_update.ps1`. The helper copies the new executable to the install volume, backs up the old executable/version, replaces the binary, restarts the service, and waits up to 90 seconds for the new agent to complete an authenticated heartbeat and write a fresh health marker. On failure, it restores the prior executable/version and restarts the previous service.
- Failed download/staging IDs and post-install rollback results are reported in a worker-signed heartbeat. The coordinator suppresses that release for the affected node to prevent a broken package from blocking its work indefinitely.
- `scripts/build-fleet-agent.ps1 -Version 1.2.3` bundles the updater helper into the installer and creates `dist/RobistNodeAgent-1.2.3-update.zip` with exactly the agent executable (Authenticode-signed only when the organization signing certificate is configured). `dist/build-info.json` records package hash and size. The package must be hosted at an HTTPS URL before publishing through `publish_fleet_agent_update`.

## Tests and build validation

- Final full unittest discovery: **81 passed, 1 skipped** (symlink creation unavailable).
- Focused signed drain/update tests cover coordinator signatures, node/nonce binding, replay rejection, active-runner cancellation, manifest validation, target restrictions, monotonic versions, failed-release suppression, package hash/size and archive staging.
- Python compilation passed for changed/new Python modules.
- PowerShell parser validation passed for `node_agent/apply_update.ps1`.
- PyInstaller build succeeded for the worker executable and setup installer. The update ZIP contains only `RobistNodeAgent.exe`; `build-info.json` records SHA-256 and byte size.
- The build used `-SkipSigning` because no organization Authenticode certificate was configured. The artifacts are unsigned development builds, not production-ready installers.
- Added revoked-identity lifecycle handling: setup detects the signed local `revoked` marker, removes both old LocalAppData and ProgramData agent-state directories, then requires a new invitation; enrollment creates a fresh device key and node ID and still requires main-PC approval. Uninstall removes the service, Program Files application and both application identity-state directories.
- Added three lifecycle tests covering revoked identity retirement, preservation of approved identity state and application-state cleanup. Focused lifecycle/drain/update tests: **12 passed**.
- Final full unittest discovery after these changes: **81 passed, 1 skipped**.

## Remaining release gates

- Exercise service stop/replace/start and both successful health confirmation and rollback on a separately installed physical worker.
- Validate signed drain delivery over both physical LAN mTLS and the HTTPS relay with a connected worker.
- Certificate renewal/rotation and recovery for non-revoked damaged/expired identities.
- Physical acceptance of fresh re-pair and uninstall/reinstall; file deletion is application-level cleanup, not forensic sanitization, and local uninstall does not itself revoke the coordinator record.
- Dashboard update progress/logs, diagnostics and secret-scrubbed support bundles.
- Production Authenticode signing, physical three-PC acceptance and independent security review.

**Commit:** `35f32b3` (`feat(fleet): add signed worker drain and update lifecycle`).
**Push:** not performed.
