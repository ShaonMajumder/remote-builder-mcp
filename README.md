# Robist Remote Builder MCP

## Architecture proposals

- [Multi-Node Fleet Architecture](docs/MULTI_NODE_FLEET_ARCHITECTURE.md) -- main-PC-controlled fleet architecture. Phases 1-4C read-only controlled execution are implemented in code. Writable remote execution, GPU orchestration, lifecycle updates, production Authenticode signing and physical fleet acceptance remain pending.




A **remote Model Context Protocol (MCP)** server in Python (`FastMCP` / `Starlette` / `Uvicorn`) exposed over HTTPS via **Cloudflare Tunnel**, built around a session-scoped **approved-workspace** security model. File discovery, reads, writes, diffs, renames, deletions, virtual environments, PowerShell/shell commands, and `pytest` runs are gated by persisted workspace approvals, transport security, and append-only audit logging.



---



## Architecture Overview



```text

+-----------------------------------------------------------------------+

|                        MCP Client (Gemini Web / IDE)                  |

|  - Reviews tool confirmations & passes session_id / approval_id       |

|  - Connects via Streamable HTTP (/mcp) or local stdio                 |

+-----------------------------------+-----------------------------------+

                                    |  HTTPS (TLS 1.3 + Bearer / OAuth)

                                    v

+-----------------------------------------------------------------------+

|                  Cloudflare Tunnel (cloudflared)                      |

|  - Public endpoint: https://builder-mcp.robist.com/mcp                |

|  - Optional Cloudflare Access / WAF rate limiting                     |

+-----------------------------------+-----------------------------------+

                                    |  127.0.0.1:8000

                                    v

+-----------------------------------------------------------------------+

|             Remote Builder MCP (server.py: FastMCP + Starlette)       |

|                                                                       |

|  [Middleware & Discovery Layer]                                       |

|   - HTMLIconHeadMiddleware (injects /icon.png link in HTML)           |

|   - MCPAuthMiddleware (Bearer token + OAuth 2.1/PKCE on /mcp)         |

|   - Discovery & Health: /, /healthz, /mcp/servers, /icon.png          |

|   - OAuth 2.1 Metadata & Endpoints: /.well-known/*, /oauth/*          |

|                                                                       |

|  [Policy & Security Gate Layer]                                       |

|   - TransportSecuritySettings (DNS rebinding host/origin allowlist)   |

|   - _require_approved_workspace (TTL, revoke, session_id, allow_write)  |

|   - _check_command (regex denylist + timeout + output byte cap)       |

|   - _GitIgnoreMatcher & _is_safe_entry (hidden, .git, symlink guard)  |

|   - _audit_log (thread-safe JSONL writes to logs/audit.jsonl)         |

|                                                                       |

|  [MCP Tool Surface (16 Tools)]                                        |

|   - Approvals: approve_workspace, list_workspace_approvals,           |

|     revoke_workspace_approval                                         |

|   - Inspection: make_tree, search_files, read_file                    |

|   - Mutations: write_file, edit_file, apply_unified_diff,             |

|     rename_path, delete_file                                          |

|   - Execution: create_venv, open_app, run_command, run_pytest          |

|   - Screenshots: capture_desktop_screenshot,                          |

|     capture_all_windows_screenshots                                   |

+-----------------------------------+-----------------------------------+

                                    |

        +---------------------------+---------------------------+

        v                                                       v

+--------------------------------+       +-------------------------------+

| Persisted State & Logs         |       | Target Workspaces             |

| - logs/approved_workspaces.json|       | - WORKSPACE_ROOT (default)    |

| - logs/audit.jsonl             |       | - BASE_DIR & EXTRA_ROOTS      |

+--------------------------------+       +-------------------------------+

```



---



## Subsystem Breakdown



### 1. Transport & Server Composition (`server.py`)

* **Dual Transport & Card Version:** Supports `streamable-http` (default, via `mcp.streamable_http_app()` + Uvicorn) and `stdio` (`--stdio` or `--transport stdio`), bumping `_mcp_card()` version to `1.6.0` with `capabilities.tools.listChanged` and a deterministic `schema_hash`.

* **Client-Side Schema Freeze Mitigation:** Exposes `GET /mcp/schema` (tool inventory + `schema_hash`), `GET /mcp/session-recovery` (SQLite session registry lookup + live-memory check), `POST /mcp/notify-tools-changed` (best-effort `notifications/tools/list_changed` broadcast across active sessions), and `schema_hash` / `tool_count` in `/healthz`. Because many chat clients still freeze a thread's `tools/list` on initial binding, clients that ignore `list_changed` must rebind or start a new thread after server restarts or connector toggles.



### Schema Fingerprint (`schema_hash`)

A **schema fingerprint** is a short, deterministic hash (a 16-character SHA-256 prefix called `schema_hash`) computed from the server's registered MCP tool definitionsâ€”their names, descriptions, and parameter schemas.



* **What It Means in Practice:**

  * **Same tools & schemas = same fingerprint:** Any client or script can compare two snapshots and know immediately that nothing changed.

  * **Any tool added, removed, or edited = different fingerprint:** Renaming a tool, changing a parameter type, or updating a description alters the hash.

* **Why It Is Useful Here:**

  * **Drift detection:** Compare `schema_hash` from `GET /mcp/schema`, `GET /healthz`, or `/.well-known/mcp.json` before and after a server restart or connector toggle.

  * **Debugging client-side schema freeze:** If the server's `schema_hash` changed after a restart but a chat thread still fails or omits the new tool, you know the issue is a frozen client binding rather than a stale server process.

  * **Cache/rebind gating:** Automation or gateways can decide whether to reuse an existing session or force a reconnect / new thread.

* **DNS Rebinding Protection:** `_build_transport_security()` restricts `allowed_hosts` and `allowed_origins` to loopback addresses plus any configured `MCP_URL` / `MCP_PUBLIC_URL` / `MCP_ALLOWED_HOSTS`.

* **Runtime Config Loading:** `_load_dotenv()` reads `.env` from `BASE_DIR` without overriding pre-existing OS environment variables, both `start.bat` and `scripts\start-mcp.bat` explicitly pin `BUILDER_MCP_DIR=%REPO_ROOT%` (with `PYTHONPATH=%REPO_ROOT%src`), and `scripts\drain_supervisor.py` (launched via `scripts\start-supervisor.bat`) provides a zero-downtime drain/reload proxy in front of Uvicorn that tracks in-flight requests, returns `503 server_draining` with `Retry-After`, health-checks `/healthz` on the replacement backend, rolls back on failure, and reports `schema_hash` changes.



### 2. Auth, Discovery & OAuth 2.1 / PKCE

* **Static & OAuth Bearer Auth:** `MCPAuthMiddleware` exempts `/`, `/healthz`, `/favicon.ico`, `/icon.png`, `/.well-known/*`, and `/oauth/*`, and enforces `hmac.compare_digest` checks on `MCP_AUTH_TOKEN` or ephemeral in-memory OAuth access tokens.

* **PKCE & Token Lifecycle:** Supports `authorization_code` (with `S256` and `plain` code challenges), `refresh_token`, and `client_credentials` grants via `/oauth/authorize` and `/oauth/token`.

* **Metadata & Operational Routes:** Exposes MCP server cards (`/.well-known/mcp.json`, `/.well-known/mcp/server-card.json`), OAuth/OIDC discovery, `/mcp/servers` gateway status, and `/healthz` diagnostics.



### 3. Workspace Approval & Sandbox Gate

* **Atomic Grant Persistence:** `approve_workspace` writes grants to `logs/approved_workspaces.json` via temp-file replacement under `_STATE_LOCK`, supporting session binding, `allow_write`, TTL clamping (`60s`â€“`604800s`), reuse of matching active grants, and immediate revocation.

* **Path & Scope Resolution:** `_resolve_candidate_path()` and `_require_approved_workspace()` validate paths against explicit `approval_id` grants or session-scoped approved roots (preferring the deepest matching root).

* **`.gitignore` & Symlink Filtering:** `_GitIgnoreMatcher` evaluates ancestor and nested `.gitignore` rules (including negations, directory-only rules, and `**` globs), always excludes `.git` and hidden entries, and blocks symlinks that escape allowed roots.



### 4. Command Execution & Audit Trail

* **Subprocess Guardrails:** `run_command` executes PowerShell (`powershell.exe -NoProfile -NonInteractive -EncodedCommand` with UTF-16LE Base64) on Windows or `/bin/sh` on POSIX inside the approved directory after `_check_command()` regex denylist checks (`DENY_PATTERNS`: `rm -rf /`, `format`, `diskpart`, `shutdown`, and `Invoke-WebRequest ... iex`), bounded by `COMMAND_TIMEOUT_SEC` (default `180s`) and `_cap_output()` byte truncation (`MAX_OUTPUT_BYTES`, default `65536`). Because it can launch any workstation binary or script via PowerShell/sh inside write-approved workspaces, **it can open any tool in your workstation** (for example, launching `Antigravity IDE.exe` directly on a target file).

* **Windows Application Resolution (open_app):** Windows launches use an ordered resolver: explicit file path, PATH / application execution alias, registered URI protocol (scheme:...), Windows Start Apps (Get-StartApps, including Microsoft Store / AppX AUMIDs), and exact-name .lnk shortcuts in the user or common Start Menu. Store apps launch through explorer.exe shell:AppsFolder\<AUMID>; URI targets are handed to the Windows shell. The resolver returns launch_method, resolved_executable, app_id, and structured errors. PowerShell receives a Base64-encoded JSON payload rather than interpolated user arguments. Existing write approval, write-lock, denylist, and audit protections remain in force. A successful result means Windows accepted the launch request; it does not guarantee the GUI finished initializing.

* **Virtualenv & Test Runner:** `create_venv` provisions `.venv`; `run_pytest` prefers `.venv`'s `pytest` binary when present.

* **Write Kill-Switch & Audit Logging:** `run_command` and write/mutation tools respect the SQLite `write_lock` setting (`_is_write_locked()`), and every approval decision, stale-session recovery rejection (`session_expired` / `reauth_required`), and gated tool call records an audit entry in SQLite (`audit_events`) and appends a JSON record (`ts`, `tool`, `decision`, `target_path`, `approval_id`, `session_id`, `detail`) to `logs/audit.jsonl`.



---



## Project Structure



```text

E:\localAI\agents\mcp_tools\remote-builder-mcp\

â”œâ”€â”€ .env                          # Local runtime & tunnel config (gitignored)

â”œâ”€â”€ .gitignore                    # Repo ignore rules

â”œâ”€â”€ 2026-12-27_06-39.png          # Reference capture / screenshot

â”œâ”€â”€ screenshots/

â”‚   â””â”€â”€ 2026-12-28_02-12.png      # Guard & Tray Dashboard audit capture (save manually)

â”œâ”€â”€ README.md                     # Architecture & operational documentation

â”œâ”€â”€ requirements.txt              # Python dependencies (mcp, starlette, uvicorn)

â”œâ”€â”€ rotate_token.py               # Atomic .env secret/token rotation helper

â”œâ”€â”€ run-tunnel.bat                # Windows Cloudflare Tunnel launcher

â”œâ”€â”€ server.py                     # FastMCP + Starlette + OAuth + tools entrypoint

â”œâ”€â”€ start-mcp.bat                 # Windows launcher (.venv, deps, .env, HTTP/stdio)

â”œâ”€â”€ youtube.md                    # Demo / video notes

â””â”€â”€ logs/

    â”œâ”€â”€ approved_workspaces.json  # Persisted workspace approval grants

    â””â”€â”€ audit.jsonl               # Append-only tool & approval audit log

```



---



## MCP Tool Surface



| Tool | Gate | Purpose |

| :--- | :--- | :--- |

| `session_info` | Read-only (no approval) | Lightweight liveness check returning `schema_hash`, `tool_count`, `write_lock`, and `db_path` |

| `list_nodes` | Read-only | List registered nodes; the main PC is registered as the local coordinator/worker |

| `get_node_info` | Read-only | Inspect node identity, hardware inventory, capabilities, and policy metadata |

| `get_fleet_telemetry` | Read-only | Read the latest coordinator-validated CPU, RAM, disk, GPU and process telemetry for one node or the fleet |
| `node_health_check` | Read-only | Check main-node health locally or report remote-worker health from fresh signed telemetry; does not execute commands |
| `grant_remote_workspace` | Active session approval | Map an approved main-PC workspace to one online worker; write access requires a write-enabled approval |
| `list_remote_workspace_grants` | Session-scoped | List remote folder grants for the current MCP session |
| `revoke_remote_workspace` | Session-scoped | Revoke a remote folder grant and cancel outstanding jobs |
| `remote_file_tree` / `remote_file_search` | Remote read grant | Browse a worker workspace |
| `remote_file_read` / `remote_file_diff` | Remote read grant | Read a bounded UTF-8 file or preview a diff on a worker |
| `remote_file_write` / `remote_file_edit` | Remote write grant + global write lock off | Write or edit a worker file |
| `grant_remote_execution` | Separate execution grant + live workspace approval | Allowlist exact worker executable paths for read-only sandboxed jobs |
| `remote_execute` | Execution grant | Run one allowlisted executable in a no-network AppContainer; workspace remains read-only |
| `get_remote_execution_job` / `cancel_remote_execution` | Session-scoped job | Inspect or cancel a remote execution job |
| `list_remote_execution_grants` / `revoke_remote_execution` | Session-scoped grant | Inspect or revoke execution grants |

| `approve_workspace` | Session / TTL / write flag | Grant or reuse a persisted workspace approval |

| `list_workspace_approvals` | Read-only | Inspect recorded approvals and expiration status |

| `revoke_workspace_approval` | Approval ID | Immediately revoke an approval grant |

| `make_tree` | Approved workspace (read) | Bounded tree excluding hidden, escaping symlinks, and `.gitignore` matches |

| `search_files` | Approved workspace (read) | Search filenames or UTF-8 content respecting `.gitignore` |

| `read_file` | Approved workspace (read) | Read UTF-8 file contents |

| `capture_desktop_screenshot` | Write-approved workspace | Capture a DPI-aware virtual-screen desktop PNG (`SetProcessDPIAware`, `SM_XVIRTUALSCREEN`â€“`SM_CYVIRTUALSCREEN`, e.g., `1920x1080`) |

| `capture_all_windows_screenshots` | Write-approved workspace | Capture every visible GUI window into timestamped PNGs using DWM bounds, `IsIconic` guards, and `PrintWindow` fallbacks |

| `write_file` | Write-approved workspace | Create or overwrite a file |

| `create_directory` | Write-approved workspace | Create a directory (`mkdir`) with optional parent creation |

| `edit_file` | Write-approved workspace | Replace the first exact text snippet match |

| `apply_unified_diff` | Write-approved workspace | Apply multi-hunk unified diffs with newline preservation |

| `rename_path` | Write-approved workspace | Move or rename a file or directory |

| `delete_file` | Write-approved workspace | Delete a file or directory (refuses workspace roots) |

| `create_venv` | Write-approved folder | Provision `.venv` via `sys.executable -m venv` |

| `open_app` | Write-approved + denylist | Resolve and launch apps through paths, PATH/aliases, URI protocols, Start Menu shortcuts, or AppX/AUMID; returns launch metadata and diagnostics |

| `run_command` | Write-approved + denylist | Execute PowerShell (`-EncodedCommand`) or `/bin/sh` with timeout and output cap |

| `run_pytest` | Approved folder (read) | Run `pytest -q` using `.venv` if present |

### Fleet enrollment and worker service (Phase 2/3)

After deploying this update, restart the main PC's existing `start.bat` once so the new LAN transport listener starts. From the main PC's tray dashboard, open **Nodes > Add Computer** and export the 10-minute, single-use invitation. Copy the invitation and `dist/RobistNodeSetup.exe` to the secondary Windows PC. Double-click the installer, select the invitation, verify the full SHA-256 coordinator fingerprint shown on the main dashboard, and approve the pending node from the main PC. The installer migrates the worker key to machine-scope DPAPI and installs the automatic Windows service. See [node_agent/README.md](node_agent/README.md) for build and installation details.

The main PC advertises `_robist-builder._tcp.local.` and accepts direct TLS 1.3 mTLS worker sessions on TCP 8766. If LAN is unavailable, the agent uses signed heartbeat messages through `POST /fleet/relay/heartbeat` over the existing HTTPS Cloudflare route. The relay uses end-to-end application signatures because Cloudflare terminates edge TLS. Heartbeats update online/offline status and carry coordinator-signed file/execution tasks plus worker-signed results. Phase 4B file operations and Phase 4C read-only executable jobs are available only through separate explicit per-node grants backed by a live MCP workspace approval. Execution uses a verified no-capability, Low-integrity AppContainer with read-only workspace access, bounded output, timeout and cancellation; shell/script-host executables are denied. Writable execution, project-mutating pytest workflows, desktop/process control and GPU workload execution remain pending.

For remote file access, first call `approve_workspace` for the main-side project and retain its `approval_id` and `session_id`. Then call `grant_remote_workspace` with the target `node_id`, the approved local folder, and the absolute folder path on the worker. Use the returned `grant_id` with `remote_file_tree`, `remote_file_search`, `remote_file_read`, `remote_file_diff`, `remote_file_write` or `remote_file_edit`. Write operations require a write-enabled approval and the main dashboard's global write lock to be off. Grants are session-scoped and can be revoked with `revoke_remote_workspace`.

For controlled read-only execution, first call `approve_workspace` on the main PC and retain its `approval_id` and `session_id`. Then call `grant_remote_execution` with the worker `node_id`, approved local folder, absolute worker workspace path, and an explicit `allowed_executables` list containing exact absolute `.exe` paths on that worker. Executables must live inside the approved workspace or a trusted Windows/Program Files directory. Keep `allow_write=false`. Use `remote_execute` with the returned `grant_id`, exact executable and argument array; poll with `get_remote_execution_job`, cancel with `cancel_remote_execution`, and revoke with `revoke_remote_execution`. Do not pass shell commands or use `cmd.exe`, PowerShell, or script-host executables. The AppContainer has no network capabilities, read-only workspace access and a 64 KiB combined output ceiling. Writable execution is intentionally rejected until staged workspace writeback is designed and tested.

`RobistNodeSetup.exe` and `RobistNodeAgent.exe` currently build as unsigned development artifacts. Production Authenticode signing requires an organization-issued code-signing certificate; do not distribute these as production-trusted installers until signed and verified. Physical worker LAN/relay acceptance and independent security review are also pending.



---



## Operational Caveats & Quickstart



* **Bind to Loopback:** Keep `BUILDER_MCP_HOST=127.0.0.1` and terminate TLS through Cloudflare Tunnel with Bearer/OAuth enabled.

* **SQLite-Backed OAuth & Session Recovery Registry:** `oauth_tokens` persists SHA-256 hashed access and refresh tokens across restarts in `builder_guard.db`, while `mcp_session_registry` records `session_id`, `client_name`, `schema_hash`, and `status` (`active` / `stale_restart`). Because live transport streams still die on process restarts, `MCPSessionRecoveryMiddleware` returns HTTP `409` (`X-MCP-Session-Recovery: user_permission_required`, JSON-RPC code `-32001`, `session_expired_restart`) on stale `POST /mcp` sessions so the user/agent can explicitly gate re-initialization.

* **IDE Disambiguation:** Always use **Antigravity IDE** (`antigravity-ide.cmd`, not the `antigravity` CLI/alias) when opening workspaces or referencing the editor in demos and docs.
* **Application Launcher Diagnostics:** Prefer a registered app name (for example whatsapp) or a URI target (whatsapp://) before hard-coding installation paths. Get-StartApps can show the registered name and AUMID. For Store apps, open_app returns launch_method=appx and app_id; success means Windows accepted activation, not that the app completed startup.

* **Start Commands:**

  ```bat

  start-mcp.bat          rem Streamable HTTP on 127.0.0.1:8000

  start-mcp.bat stdio    rem Local stdio transport

  run-tunnel.bat         rem Cloudflare Tunnel (auto-installs cloudflared with winget if missing)

  ```

* **Cloudflare Tunnel dependency:** `scripts\run-tunnel.bat` first checks the project `bin\` directory, common Windows install locations, and `PATH`. If `cloudflared.exe` is missing, it installs `Cloudflare.cloudflared` using `winget install --id Cloudflare.cloudflared --exact --accept-source-agreements --accept-package-agreements`, then resolves the executable again. Windows **App Installer / winget** is required only for this first-time automatic installation; otherwise install cloudflared manually or add it to `PATH`. The tunnel token remains read from the local, gitignored `.env` file.



---



## Live Guard & Tray Dashboard Capture



![Robist Remote Builder â€” Guard & Tray Dashboard (2026-12-28 02:12)](./screenshots/2026-12-28_02-12.png)



* **Captured State:** Server `ONLINE`, `Active Grants: 4`, `Denials(5m): 0`, `Lock: OFF`, showing live `allowed_by_id` audit entries across `edit_file`, `make_tree`, `read_file`, and `search_files` on `E:\localAI\agents\mcp_tools\test`.



---



## Next Demo Topic



* **Live OAuth + Streamable HTTP Connector Recovery (v1.6.1):** Connect the remote builder MCP endpoint in Gemini, diagnose the 2026-12-29 `409 Conflict` handshake race via `start-mcp-20261229-025003.log`, `audit.jsonl`, and `builder_guard.db`, and verify `SERVER_STARTED_AT` + `SESSION_RESTART_GRACE_SEC = 15`.

* **open_app Windows Application Resolver:** Launch desktop and Store apps by friendly name, executable path, PATH / execution alias, Start Menu shortcut, or registered URI protocol. Demonstrate whatsapp resolving its Start Apps AUMID through shell:AppsFolder; compare direct-path and whatsapp:// launches, then inspect launch_method, app_id, structured failures, and audit entries.

* **`create_directory` (`mkdir`):** Create project or workspace folders with optional parent creation inside write-approved scopes.

* **`capture_all_windows_screenshots`:** Enumerate open GUI windows into timestamped folders (`DWMWA_EXTENDED_FRAME_BOUNDS` bounds, `IsIconic` minimized guards, and `PrintWindow` `3 -> 2 -> 0` fallback chain).

* **`capture_desktop_screenshot`:** Capture a DPI-aware virtual-screen desktop PNG (`SetProcessDPIAware`, `SM_XVIRTUALSCREEN`â€“`SM_CYVIRTUALSCREEN`, verified at `1920x1080` after fixing `1280x720` clipping, plus noting the `workspaces\screenshots\` relative-path behavior).

* **Guard & Tray Dashboard:** SQLite-persisted workspace approvals, `allowed_by_id` audit telemetry, instant grant revocation, and write-lock controls.

* **Client-Side Schema Freeze & Hot-Swap Recovery:** Demonstrate why chat clients lock `tools/list` on thread binding, how the deterministic `schema_hash` fingerprint (16-char SHA-256 prefix over tool names, descriptions, and parameter schemas) from `GET /mcp/schema`, `/healthz`, or `/.well-known/mcp.json` detects drift and gates cache/rebind decisions after a restart or connector toggle, how `POST /mcp/notify-tools-changed` triggers `notifications/tools/list_changed`, and when to open a fresh thread/rebind.

* **Restart-Safe Auth & User-Gated Session Recovery:** Show how SQLite-persisted `oauth_tokens` survive `server.py` restarts while `mcp_session_registry` and `MCPSessionRecoveryMiddleware` (`409 session_expired_restart`) require explicit user confirmation before dropping a cached `Mcp-Session-Id` and re-running `initialize` + `tools/list`.

* **Wired Session Recovery & Refresh-Token Verification (`192db6b`):** Demo the active `MCPSessionRecoveryMiddleware` (`409 session_expired_restart` + `X-MCP-Session-Recovery: user_permission_required`), `GET /mcp/session-recovery` registry queries, SQLite-backed `refresh_token` renewals across restarts, and `session_expired` / `reauth_required` audit logging in `audit_events` + `logs/audit.jsonl`.

* **Liveness Check Without Workspace Approval (`session_info`):** Call `session_info()` to verify server health, `schema_hash`, `tool_count`, `write_lock`, and `db_path` before approving any workspace.

* **Launcher Env Pinning (`BUILDER_MCP_DIR`):** Verify `start.bat` and `scripts\start-mcp.bat` export `BUILDER_MCP_DIR=%REPO_ROOT%` alongside `PYTHONPATH=%REPO_ROOT%src` across restarts.

* **Graceful Drain & Hot-Swap Reload (`scripts\drain_supervisor.py`):** Run `scripts\start-supervisor.bat`, inspect `GET /_supervisor/status`, trigger `POST /_supervisor/reload` during a `src/` edit to watch in-flight requests drain (`503 server_draining` + `Retry-After`), confirm `/healthz` cutover + rollback safety, and check whether `schema_hash` changed.



---



## Hold Feature



* **Session Refresh & Tool Discovery:** Restart/reconnect MCP clients so newly added tools appear in `tools/list`.



* **`mcp-fleet-gateway` Consolidation:** Unify `remote-builder-mcp` with `host-spec-mcp` behind a single OAuth 2.1/PKCE edge.



* **Commit & Push to `main` (`E:\localAI\agents\mcp_tools\remote-builder-mcp`):** Hold automated/agent-driven `git add` / `git commit` / `git push origin main` workflows from this repo until explicitly requested, keeping release pushes deliberate and reviewed.



* **`mcp-fleet-gateway` Consolidation:** Unify `remote-builder-mcp` with `host-spec-mcp` behind a single OAuth 2.1/PKCE edge.

## Incident & Recovery History

### 2026-12-29 Post-Update Handshake Race (Resolved in v1.6.1)

* **Log:** `start-mcp-20261229-025003.log`
* **Flow:** OAuth discovery, authorize (`302`), and token exchange (`200`) succeeded; Uvicorn opened session `b768d78c…f63dfbf5dee47`.
* **Failure:** A concurrent `POST /mcp` probe hit `MCPSessionRecoveryMiddleware` before the transport session was visible as live, causing a false `409 Conflict` (`session_expired_restart` / `reauth_required` in `audit.jsonl` and `builder_guard.db`), followed by `401 Unauthorized` on cleanup `DELETE /mcp` and a Gemini connector error.
* **Root Cause:** `MCPSessionRecoveryMiddleware` treated any pre-existing SQLite session not yet in `mcp._session_manager._sessions` as a stale post-restart session without a startup boundary or creation grace window.
* **Fix:** Added `SERVER_STARTED_AT` and `SESSION_RESTART_GRACE_SEC = 15` in `src/remote_builder_mcp/server.py` so `409 session_expired_restart` only fires for pre-restart sessions outside the grace window.

## Releases

- **v1.4.0** (`8ef5bb4` -- includes `2c74e2b`, `27f5817`, `8ef5bb4`): Workspace approvals, `.gitignore`-aware `make_tree`, file/diff tools, and token rotation. See [RELEASE_NOTES.md](RELEASE_NOTES.md).
- **v2.0.0** (`HEAD` -- commits after `8ef5bb4`): SQLite OAuth/session persistence, `MCPSessionRecoveryMiddleware`, audit logging, `schema_hash` hot-swap endpoints, `session_info`, `BUILDER_MCP_DIR` pinning, and `scripts/drain_supervisor.py`. See [RELEASE_NOTES.md](RELEASE_NOTES.md).


