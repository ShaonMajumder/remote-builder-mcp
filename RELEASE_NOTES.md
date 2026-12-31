# Release Notes

## Unreleased

### Multi-node fleet implementation
- Added a self-contained PyInstaller build for `RobistNodeAgent.exe` and `RobistNodeSetup.exe`, a Windows SCM service, machine-scope DPAPI state migration, ProgramData ACL hardening and bounded service recovery.
- Added Authenticode signing/verification automation. The current build is explicitly unsigned because no organization-issued code-signing certificate/private key or SignTool is available on the build PC.
- Added main-PC TLS 1.3 mTLS listener on TCP 8766, mDNS/DNS-SD coordinator discovery and secondary-agent LAN connection logic.
- Added signed HTTPS relay heartbeats through the existing Cloudflare route, coordinator-signed acknowledgements, replay protection, revocation checks and stale-node offline transitions.
- Added Phase 4A signed hardware telemetry to LAN and HTTPS-relay heartbeats, including bounded CPU/RAM/disk/NVIDIA GPU/process snapshots, coordinator validation, replay-resistant signature binding and SQLite persistence.
- Added the read-only `get_fleet_telemetry` MCP tool and telemetry-backed remote `node_health_check`; the Nodes dashboard now shows CPU/RAM utilization, GPU names and telemetry freshness.
- Added `psutil` dependency and security/collector tests. Remote execution remains disabled. Existing worker executables must be rebuilt; physical installation on the GPU PC and work laptop, production signing and three-PC network acceptance remain release gates.
- Implemented Phase 4B remote file operations: coordinator-owned per-node workspace grants backed by active MCP workspace approvals, short-lived coordinator-signed tasks over LAN mTLS and signed HTTPS relay heartbeats, worker-side signature/expiry/node validation, confined tree/search/read/write/edit/diff execution, worker-signed results, replay-safe result caching, main-side result verification, bounded waits, audit events and global write-lock enforcement. Added dispatch, tamper, revocation and TLS transport integration tests. Arbitrary remote commands and GPU workloads remain disabled.
- Implemented Phase 4C controlled read-only execution: separate session-scoped execution grants backed by live workspace approvals and exact executable allowlists; coordinator-signed expiring jobs over LAN/relay heartbeats; worker signature and policy validation; per-job AppContainer verified as no-capability and Low-integrity; read-only workspace ACL; private temp/profile directories; sanitized environment and restricted inherited handles; Job Object process-tree/resource limits; bounded 64 KiB output pipes; timeout/cancellation; worker-signed results and replay cache. Added MCP grant/execute/status/cancel/revoke tools and Windows security tests for network isolation, service-state secrecy, ACL denial and output/cancellation bounds. Writable execution, mutating pytest, GPU jobs and physical worker acceptance remain pending.

### Documentation
- Added and updated `docs/MULTI_NODE_FLEET_ARCHITECTURE.md` with the main-PC-controlled fleet architecture, implementation status, security boundaries and phased roadmap.
- Implemented Phase 1 main-node registry and Phase 2 enrollment foundation: DPAPI-protected coordinator/Node CA identities, signed single-use invitations, worker proof-of-possession, pending approval, worker certificate issuance, main-dashboard enrollment controls, enrollment HTTP endpoints and an enrollment-only Windows bootstrap client.
- Added focused fleet security tests, `node_agent/README.md`, and explicit cryptography/psutil dependencies. The installer and service, LAN mTLS and signed HTTPS relay heartbeat transport are implemented in code; the current executables remain unsigned development builds. Remote file/command execution, updates and full security acceptance remain pending.

### Improvements & Fixes
- Expanded Windows open_app resolution beyond PATH: supports direct paths, executable aliases, registered URI protocols, Start Apps / Microsoft Store AppX AUMIDs, and Start Menu shortcuts. Returns structured launch metadata and records the selected method in the audit trail.
- `scripts/run-tunnel.bat` now detects `cloudflared.exe` in project-local and common Windows locations or on `PATH`, automatically installs Cloudflare Tunnel with winget when missing, and verifies the executable is available before starting the token-authenticated tunnel.

## v1.4.0 (First Release)
Anchor commit: `8ef5bb4` (includes `2c74e2b`, `27f5817`, and `8ef5bb4`).

### Features
- Session-scoped workspace approval grants with TTL, write flags, revocation, and audit logging (`logs/approved_workspaces.json`).
- Approval enforcement across file, virtual-environment, command, and pytest tools.
- `.gitignore`-aware `make_tree` filtering hidden entries and escaping symlinks.
- File and diff tooling plus updated architecture documentation (`.env.example`, `README.md`, `server.py`).

### Improvements & Fixes
- Added token rotation tooling (`rotate_token.py`), tunnel/startup scripts (`run-tunnel.bat`, `start-mcp.bat`), and Talisman ignore rules (`.talismanrc`).

---

## v2.0.0 (Second Release)
Anchor commit: `HEAD` (all commits after `8ef5bb4` through `HEAD`).

### Features
- SQLite-backed OAuth token and MCP session registry persistence in `builder_guard.db`.
- `MCPSessionRecoveryMiddleware` returning `409 session_expired_restart` with `X-MCP-Session-Recovery: user_permission_required` and `GET /mcp/session-recovery`.
- Schema fingerprinting (`schema_hash`), `GET /mcp/schema`, `POST /mcp/notify-tools-changed`, and `/healthz` diagnostics.
- Read-only `session_info` MCP liveness tool without requiring workspace approval.
- Workstation tools including `create_directory` and `open_app`.
- Graceful reload and drain supervisor (`scripts/drain_supervisor.py` and `scripts/start-supervisor.bat`) with in-flight draining, `503 server_draining` + `Retry-After`, `/healthz` verification, and rollback safety.

### Improvements & Fixes
- Removed `MCP_AUTH_TOKEN`, hardened OAuth/refresh-token validation, and added timestamped startup/tunnel logs.
- Logged `session_expired` / `reauth_required` recovery events to SQLite `audit_events` and `logs/audit.jsonl`.
- Used `EncodedCommand` in `run_command` and fixed DPI-aware desktop capture.
- Pinned `BUILDER_MCP_DIR=%REPO_ROOT%` and `PYTHONPATH=%REPO_ROOT%src` in `start.bat` and `scripts/start-mcp.bat`.
- Added `.talismanrc` checksum ignore for low-severity header-forwarding detection in `scripts/drain_supervisor.py`.
