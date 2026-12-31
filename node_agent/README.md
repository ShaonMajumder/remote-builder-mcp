# Robist Node Agent — Windows installer and worker service

The secondary PC runs a lightweight Windows service. It does not run another MCP server or Cloudflare Tunnel.

## Main PC workflow

1. Start the existing main PC with `start.bat`.
2. Open tray dashboard → **Nodes** → **Add Computer**.
3. Save the 10-minute, single-use `robist-node-invitation.json` file.
4. Copy that invitation and `dist/RobistNodeSetup.exe` to the secondary PC.
5. Keep the coordinator SHA-256 fingerprint displayed by the main dashboard available for verification.

## Secondary PC installation

1. Double-click `RobistNodeSetup.exe` and approve the normal Windows UAC prompt.
2. Select the invitation JSON exported by the main PC.
3. Enter the full coordinator fingerprint shown on the main dashboard. Do not copy the fingerprint from the invitation itself as the trust decision.
4. The installer performs enrollment, waits for main-PC approval, migrates the device key to machine-scope DPAPI, installs the Windows service and configures bounded restart recovery.
5. Approve the pending computer in the main PC's Nodes dashboard.

The service runs as LocalSystem and stores its protected identity under `%ProgramData%\Robist\NodeAgent`. The installer does not copy the user-scoped DPAPI ciphertext unchanged: it decrypts it in the elevated user context and re-protects the key with machine-scope DPAPI before service startup. ProgramData ACLs are restricted to SYSTEM and Administrators.

The Node Agent service itself remains LocalSystem for machine-level service, transport and workspace ACL management. A remote executable is not resumed as an unrestricted service process: the worker creates a per-job AppContainer token, verifies TokenIsAppContainer, an empty capability set and Low integrity, then gives that token read/execute access to the approved workspace and write access only to its private temporary profile. This is a restricted token derived by Windows from the service process; the installed LocalSystem-origin token and broker/service attack surface still require independent validation on a secondary PC before production rollout. Writable workspace execution remains disabled.

## Transport

- LAN-first discovery uses mDNS/DNS-SD service `_robist-builder._tcp.local.`.
- Direct LAN sessions use TLS 1.3 mutual authentication with the worker client certificate issued by the main Node CA.
- If LAN is unavailable, the agent sends certificate-bound, signed heartbeat messages over the existing HTTPS coordinator URL. The coordinator signs every heartbeat acknowledgement. Cloudflare terminates edge TLS, so the relay is application-authenticated and is not described as end-to-end mTLS.
- Heartbeat interval is 15 seconds; the main registry marks a worker offline after 45 seconds without an authenticated heartbeat.
- Each heartbeat carries a bounded CPU, RAM, disk, NVIDIA GPU and process-resource snapshot. The worker Ed25519 signature covers the complete telemetry payload; the main coordinator validates and stores it before exposing it to MCP/dashboard clients.
- Telemetry is capped at 8 KiB, with up to eight disks, eight GPUs and ten process summaries. Process command lines, environment variables and file contents are not collected.
- Phase 4B enables coordinator-signed, expiring file tasks (tree/search/read/write/edit/diff) over the existing LAN mTLS or signed relay heartbeat. Each task is bound to a worker node and a main-side session-scoped workspace grant; the worker returns a device-signed result. Worker path confinement and replay caching are enforced locally.
- Phase 4C enables exact-executable, read-only jobs only after a separate main-side execution grant. The worker verifies the coordinator-signed task and runs it in a per-job AppContainer with no capabilities, Low integrity, a read-only workspace ACL, a private writable temp/profile area, a Job Object process tree, timeout/cancellation and a 64 KiB combined output limit. The token is checked before the process is resumed; local service-state files, workspace ACL changes and loopback networking are denied by tests.
- Shell/script-host executables are denied. Allowlisted executables must reside inside the approved workspace or a trusted Windows/Program Files directory. Writable execution and project-mutating pytest workflows remain disabled until isolated workspace writeback is implemented. The main coordinator remains the only authorization authority; the worker never accepts inbound unauthenticated requests.
- Revocation is delivered as a coordinator-signed heartbeat acknowledgement. A revoked worker verifies the command, cancels active execution and ComfyUI work, persists the revoked state locally, and exits its service loop; later service starts refuse to reconnect and revoked identities cannot receive further tasks.
- Signed agent updates are offered only to explicitly targeted nodes and only when they are idle. The worker verifies the coordinator signature, target node, HTTPS URL, package size and SHA-256, stages a ZIP containing exactly RobistNodeAgent.exe, and launches the installed updater helper. The helper backs up the current executable, replaces it, restarts the service, waits for a fresh authenticated-heartbeat health marker and restores the previous executable/version if the check fails.
- Build with scripts\build-fleet-agent.ps1 -Version 1.2.3. The output dist\RobistNodeAgent-1.2.3-update.zip contains exactly RobistNodeAgent.exe; dist\build-info.json records its SHA-256 and byte size. The executable is Authenticode-signed only when the organization signing certificate is configured; otherwise it is an unsigned development artifact. Host the ZIP at an HTTPS URL, then use the main MCP tool publish_fleet_agent_update with that URL, hash, size and an explicit target-node list. A failed package is reported by the worker and suppressed for that node so it can continue receiving jobs.

## Build and signing

From the repository root on Windows:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build-fleet-agent.ps1 -Version 1.2.3
```

Outputs:
- `dist\RobistNodeAgent.exe` — service executable.
- `dist\RobistNodeSetup.exe` — self-contained installer with the updater helper bundled.
- `dist\RobistNodeAgent-1.2.3-update.zip` — update package containing exactly `RobistNodeAgent.exe`.
- `dist\build-info.json` — hashes, update package size and signing state. Host the ZIP over HTTPS and publish its URL/hash/size with `publish_fleet_agent_update` for an explicit list of worker node IDs.

For production Authenticode signing, provision an organization-issued code-signing certificate with its private key in the CurrentUser or LocalMachine certificate store, set `ROBIST_SIGNING_CERT_THUMBPRINT`, and make `signtool.exe` available on PATH. The build script signs and verifies both executables. Without that certificate, the artifacts are unsigned development builds and must not be distributed as production-trusted installers.

## Current limitations

- Physical installation/service lifecycle and the initial three-PC acceptance run have not yet been completed.
- A production Authenticode signature is blocked on the organization's code-signing certificate.
- The coordinator still uses the explicit SHA-256 first-trust ceremony until the offline Robist trust-root signing ceremony is completed.
- Signed remote drain and signed staged agent update/rollback are implemented in code, but live service replacement/rollback has not been exercised on an installed secondary worker. Workers from pre-update builds need a one-time reinstall with the latest `RobistNodeSetup.exe` to install the updater helper and begin reporting their agent version; subsequent releases can be applied automatically.
- Controlled read-only execution and ComfyUI dispatch are implemented in code; physical AppContainer, GPU-worker and LAN/relay acceptance remain pending.
- A signed-revoked identity is retired locally before a fresh enrollment: setup removes the old LocalAppData/ProgramData agent state, generates a new device key and node ID, and requires a new invitation plus main-PC approval. Uninstall removes both application state directories and the Program Files app; revoke from the main PC first because local uninstall does not itself revoke the coordinator record. File deletion is not forensic media sanitization.
- The main PC can issue `uninstall_fleet_node(node_id, confirmation="UNINSTALL")`. The coordinator revokes the node first, then sends a signed remote-uninstall command on the worker's next authenticated LAN or relay heartbeat. The worker cancels active work and launches a separate PowerShell helper that disables service recovery, stops/removes the service and deletes Program Files, ProgramData and per-user LocalAppData agent state. Offline workers remain revoked and wait to reconnect. This is application-file cleanup, not forensic sanitization; coordinator audit history is retained.
- Worker X.509 certificate renewal is automatic: the coordinator stages a replacement when 30 days or less remain, keeps the current certificate until the worker proves the replacement on a later heartbeat, and re-offers the same pending certificate after a lost response. The worker verifies the signed coordinator response and Node CA chain, checks the replacement is bound to the same device key/node ID, atomically installs it, then reconnects. If a certificate has expired, recovery is relay-only and returns no work or telemetry acceptance; the worker then reconnects using the renewed certificate.
- Device-key/Node-CA rotation and an automated dashboard-guided recovery flow for damaged DPAPI identity material remain pending. Enrollment now fails closed when an existing protected device key cannot be decrypted or is not a valid 32-byte Ed25519 key: it preserves the original key and node ID, refuses to generate a replacement under the same identity, and directs the operator to restore the original Windows DPAPI context or revoke and use the approved fresh-pairing flow. Dashboard diagnostics, physical service/uninstall acceptance and independent security review remain pending.
