# Agent Notes — Fleet Phase 2 Packaging and Phase 3 Authenticated Transport

Date: 2026-12-31

## Objective

Keep the main PC as the only coordinator and MCP endpoint. Secondary Windows PCs run a lightweight SCM-managed Robist Node Agent. No secondary MCP server or Cloudflare Tunnel is installed.

## Implemented

### Phase 2 — Windows package and service
- Added `node_agent/agent.py` for persistent worker heartbeat operation and bounded reconnect.
- Added `node_agent/service.py` as the Windows Service Control Manager entry point.
- Added `node_agent/installer.py` to elevate through UAC, collect the invitation and manually verified coordinator fingerprint, complete enrollment, migrate the device private key to machine-scope DPAPI, apply ProgramData ACLs, install the service and configure restart recovery.
- Added `scripts/build-fleet-agent.ps1` to build self-contained `RobistNodeAgent.exe` and `RobistNodeSetup.exe`.
- Added `scripts/sign-fleet-binaries.ps1` to Authenticode-sign and verify both executables using an organization-issued certificate thumbprint.
- Added PyInstaller, pywin32 and zeroconf dependencies.
- Build output currently exists in `dist/`; both executables are unsigned development builds because no code-signing certificate/private key or signtool.exe is available on this PC.

### Phase 3 — Authenticated control channel
- Added `src/remote_builder_mcp/fleet_transport.py`.
- Main coordinator starts a TLS 1.3 mTLS listener on TCP 8766 and advertises its coordinator ID through `_robist-builder._tcp.local.`.
- The worker discovers the main PC with mDNS, validates the TLS certificate against its pinned Node CA and checks the coordinator URI SAN.
- Main validates worker client certificate, exact certificate/registry binding, node ID, trust state, revocation, timestamp and signed nonce on every heartbeat.
- Added HTTPS relay heartbeat endpoint `POST /fleet/relay/heartbeat`. Worker proof is signed with its device key; the main coordinator signs the acknowledgement. This is application-authenticated relay traffic because Cloudflare terminates edge TLS, not end-to-end mTLS through Cloudflare.
- Added persistent heartbeat nonce replay protection and online/offline status transitions. Offline but still approved nodes may reconnect; revoked nodes cannot.
- Worker heartbeat interval is 15 seconds; the main registry marks a worker offline after 45 seconds without an authenticated heartbeat.
- Remote command/file/test/GPU execution remains disabled.

## Security boundaries

- Discovery is only a hint; it never marks a worker online.
- Direct LAN transport uses TLS 1.3 mutual certificate authentication.
- Relay heartbeat messages use signed application-layer proof and coordinator-signed acknowledgements.
- Worker private keys are generated locally and never sent to the main PC.
- Installer converts user-scoped DPAPI key material to machine-scope DPAPI for the LocalSystem service; the ProgramData state directory is restricted to SYSTEM and Administrators.
- No production Authenticode trust is claimed. A real organization-issued signing certificate is required.
- Coordinator trust remains explicit SHA-256 fingerprint pinning until the offline Robist trust-root ceremony exists.
- No remote execution is enabled.

## Validation

- Python compilation passed for fleet, transport, server, enrollment, service and installer modules.
- `python -m unittest discover -s tests -v`: 18 tests passed.
- Tests cover enrollment proof, invitation replay/revocation, worker certificate issuance, signed heartbeat replay rejection, offline reconnect, revoked worker rejection, coordinator transport certificate, machine-scope DPAPI round-trip and TLS 1.3 mTLS handshake.
- PyInstaller built both EXEs successfully.
- Physical service installation, boot recovery, LAN/mDNS on the actual GPU PC and laptop, Cloudflare relay from those PCs, sleep/resume and full three-node operation remain untested.

## Remaining work / release gates

1. Obtain an organization-issued Authenticode code-signing certificate and private key; run the signing pipeline and verify both EXEs.
2. Copy installer plus invitation to the GPU PC and laptop; install and approve each from the main dashboard.
3. Verify the service starts at boot, reconnects after sleep/network changes, switches LAN/relay and is blocked immediately after revocation.
4. Validate firewall/mDNS behavior and ensure TCP 8766 is reachable only on intended private LAN profiles.
5. Complete full security acceptance and independent review.
6. Implement remote job/file/test/GPU execution only after policy parity, per-node workspace grants, write-lock enforcement, bounded execution, cancellation and audit are complete.
7. Add signed updates, rollback, certificate renewal and secure re-pair.

## Commit boundary

This change includes Phase 2 packaging/service, Phase 3 heartbeat transport, tests, build/sign scripts, status docs and this agent note. Preserve unrelated existing changes in `AGENT.md` and unrelated screenshots.
