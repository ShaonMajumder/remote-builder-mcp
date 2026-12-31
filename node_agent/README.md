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
- Shell/script-host executables are denied. Allowlisted executables must reside inside the approved workspace or a trusted Windows/Program Files directory. Writable execution and project-mutating pytest workflows remain disabled until isolated workspace writeback is implemented. GPU jobs, desktop/process control and signed update execution are pending. The main coordinator remains the only authorization authority; the worker never accepts inbound unauthenticated requests.

## Build and signing

From the repository root on Windows:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build-fleet-agent.ps1
```

Outputs:
- `dist\RobistNodeAgent.exe` — service executable.
- `dist\RobistNodeSetup.exe` — self-contained installer.
- `dist\build-info.json` — hashes and signing state.

For production Authenticode signing, provision an organization-issued code-signing certificate with its private key in the CurrentUser or LocalMachine certificate store, set `ROBIST_SIGNING_CERT_THUMBPRINT`, and make `signtool.exe` available on PATH. The build script signs and verifies both executables. Without that certificate, the artifacts are unsigned development builds and must not be distributed as production-trusted installers.

## Current limitations

- Physical installation/service lifecycle and the initial three-PC acceptance run have not yet been completed.
- A production Authenticode signature is blocked on the organization's code-signing certificate.
- The coordinator still uses the explicit SHA-256 first-trust ceremony until the offline Robist trust-root signing ceremony is completed.
- Controlled read-only execution is implemented in code but has not been accepted on an installed secondary service; writable execution, GPU jobs, desktop/process control and independent security review remain pending.
