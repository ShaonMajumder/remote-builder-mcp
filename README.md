# Robist Remote Builder MCP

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
|  [MCP Tool Surface (14 Tools)]                                        |
|   - Approvals: approve_workspace, list_workspace_approvals,           |
|     revoke_workspace_approval                                         |
|   - Inspection: make_tree, search_files, read_file                    |
|   - Mutations: write_file, edit_file, apply_unified_diff,             |
|     rename_path, delete_file                                          |
|   - Execution: create_venv, run_command, run_pytest                   |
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
* **Dual Transport & Card Version:** Supports `streamable-http` (default, via `mcp.streamable_http_app()` + Uvicorn) and `stdio` (`--stdio` or `--transport stdio`), bumping `_mcp_card()` version to `1.4.0`.
* **DNS Rebinding Protection:** `_build_transport_security()` restricts `allowed_hosts` and `allowed_origins` to loopback addresses plus any configured `MCP_URL` / `MCP_PUBLIC_URL` / `MCP_ALLOWED_HOSTS`.
* **Runtime Config Loading:** `_load_dotenv()` reads `.env` from `BASE_DIR` without overriding pre-existing OS environment variables.

### 2. Auth, Discovery & OAuth 2.1 / PKCE
* **Static & OAuth Bearer Auth:** `MCPAuthMiddleware` exempts `/`, `/healthz`, `/favicon.ico`, `/icon.png`, `/.well-known/*`, and `/oauth/*`, and enforces `hmac.compare_digest` checks on `MCP_AUTH_TOKEN` or ephemeral in-memory OAuth access tokens.
* **PKCE & Token Lifecycle:** Supports `authorization_code` (with `S256` and `plain` code challenges), `refresh_token`, and `client_credentials` grants via `/oauth/authorize` and `/oauth/token`.
* **Metadata & Operational Routes:** Exposes MCP server cards (`/.well-known/mcp.json`, `/.well-known/mcp/server-card.json`), OAuth/OIDC discovery, `/mcp/servers` gateway status, and `/healthz` diagnostics.

### 3. Workspace Approval & Sandbox Gate
* **Atomic Grant Persistence:** `approve_workspace` writes grants to `logs/approved_workspaces.json` via temp-file replacement under `_STATE_LOCK`, supporting session binding, `allow_write`, TTL clamping (`60s`–`604800s`), reuse of matching active grants, and immediate revocation.
* **Path & Scope Resolution:** `_resolve_candidate_path()` and `_require_approved_workspace()` validate paths against explicit `approval_id` grants or session-scoped approved roots (preferring the deepest matching root).
* **`.gitignore` & Symlink Filtering:** `_GitIgnoreMatcher` evaluates ancestor and nested `.gitignore` rules (including negations, directory-only rules, and `**` globs), always excludes `.git` and hidden entries, and blocks symlinks that escape allowed roots.

### 4. Command Execution & Audit Trail
* **Subprocess Guardrails:** `run_command` executes PowerShell on Windows or `/bin/sh` on POSIX inside the approved directory after `_check_command()` regex denylist checks, `C:\` drive path/command guardrails (`_is_c_drive_path`, `_is_protected_c_drive_path`, `C_DRIVE_BLOCKED_COMMANDS`), non-blocking Windows alarm alerts (`_trigger_c_drive_alarm`), `COMMAND_TIMEOUT_SEC`, and `_cap_output()` byte truncation.
* **Virtualenv & Test Runner:** `create_venv` provisions `.venv`; `run_pytest` prefers `.venv`'s `pytest` binary when present.
* **Audit Logging:** Every approval decision and gated tool call appends a JSON record (`ts`, `tool`, `decision`, `target_path`, `approval_id`, `session_id`, `detail`) to `logs/audit.jsonl`.

---

## Project Structure

```text
E:\localAI\agents\mcp_tools\remote-builder-mcp\
├── .env                          # Local runtime & tunnel config (gitignored)
├── .gitignore                    # Repo ignore rules
├── 2026-12-27_06-39.png          # Reference capture / screenshot
├── screenshots/
│   └── 2026-12-28_02-12.png      # Guard & Tray Dashboard audit capture (save manually)
├── README.md                     # Architecture & operational documentation
├── requirements.txt              # Python dependencies (mcp, starlette, uvicorn)
├── rotate_token.py               # Atomic .env secret/token rotation helper
├── run-tunnel.bat                # Windows Cloudflare Tunnel launcher
├── server.py                     # FastMCP + Starlette + OAuth + tools entrypoint
├── start-mcp.bat                 # Windows launcher (.venv, deps, .env, HTTP/stdio)
├── youtube.md                    # Demo / video notes
└── logs/
    ├── approved_workspaces.json  # Persisted workspace approval grants
    └── audit.jsonl               # Append-only tool & approval audit log
```

---

## MCP Tool Surface

| Tool | Gate | Purpose |
| :--- | :--- | :--- |
| `approve_workspace` | Session / TTL / write flag | Grant or reuse a persisted workspace approval |
| `list_workspace_approvals` | Read-only | Inspect recorded approvals and expiration status |
| `revoke_workspace_approval` | Approval ID | Immediately revoke an approval grant |
| `make_tree` | Approved workspace (read) | Bounded tree excluding hidden, escaping symlinks, and `.gitignore` matches |
| `search_files` | Approved workspace (read) | Search filenames or UTF-8 content respecting `.gitignore` |
| `read_file` | Approved workspace (read) | Read UTF-8 file contents |
| `capture_window_screenshot` | Approved / write-approved workspace | Enumerate open GUI windows or capture a window PNG screenshot |
| `write_file` | Write-approved workspace | Create or overwrite a file |
| `create_directory` | Write-approved workspace | Create a directory (`mkdir`) with optional parent creation |
| `edit_file` | Write-approved workspace | Replace the first exact text snippet match |
| `apply_unified_diff` | Write-approved workspace | Apply multi-hunk unified diffs with newline preservation |
| `rename_path` | Write-approved workspace | Move or rename a file or directory |
| `delete_file` | Write-approved workspace | Delete a file or directory (refuses workspace roots) |
| `create_venv` | Write-approved folder | Provision `.venv` via `sys.executable -m venv` |
| `run_command` | Write-approved + denylist | Execute PowerShell or `/bin/sh` with timeout and output cap |
| `run_pytest` | Approved folder (read) | Run `pytest -q` using `.venv` if present |

---

## Operational Caveats & Quickstart

* **Bind to Loopback:** Keep `BUILDER_MCP_HOST=127.0.0.1` and terminate TLS through Cloudflare Tunnel with Bearer/OAuth enabled.
* **Ephemeral OAuth Stores:** `_AUTH_CODES`, `_ACCESS_TOKENS`, and `_REFRESH_TOKENS` live in memory in `server.py`, so server restarts invalidate active OAuth tokens.
* **IDE Disambiguation:** Always use **Antigravity IDE** (`antigravity-ide.cmd`, not the `antigravity` CLI/alias) when opening workspaces or referencing the editor in demos and docs.
* **Start Commands:**
  ```bat
  start-mcp.bat          rem Streamable HTTP on 127.0.0.1:8000
  start-mcp.bat stdio    rem Local stdio transport
  run-tunnel.bat         rem Cloudflare Tunnel
  ```

---

## Live Guard & Tray Dashboard Capture

![Robist Remote Builder — Guard & Tray Dashboard (2026-12-28 02:12)](./screenshots/2026-12-28_02-12.png)

* **Captured State:** Server `ONLINE`, `Active Grants: 4`, `Denials(5m): 0`, `Lock: OFF`, showing live `allowed_by_id` audit entries across `edit_file`, `make_tree`, `read_file`, and `search_files` on `E:\localAI\agents\mcp_tools\test`.

---

## Next Demo Topic

* **Next Demo: In-MCP `C:\` Drive Command Guardrails & Alarm Demo** — Live walkthrough of `remote-builder-mcp` enforcing its own `C:\` command policy before subprocess launch:
  * **Guard & Tray Dashboard + `mcp-fleet-gateway`:** SQLite-persisted workspace approvals, `allowed_by_id` audit telemetry, instant grant revocation / write-lock controls, and unifying `remote-builder-mcp` with `host-spec-mcp` behind a single OAuth 2.1/PKCE edge.
  * **New Tools & Session Refresh:** Demonstrating `create_directory` (`mkdir`) and `capture_window_screenshot` (window enumeration, `PrintWindow` capture, and server restart/refresh so live MCP clients expose newly added tools).
  * **`C:\` Drive Guardrails & Audible Alarm:** Blocking `C:\` root and protected system paths (`Windows`, `Program Files`, `ProgramData\Microsoft`, `Recovery`, `Boot`), rejecting destructive/reboot commands (`Restart-Computer`, `Stop-Computer`, `shutdown`, `bcdedit`, `diskpart`, `format`, `vssadmin delete`, `wbadmin`, `cipher /w`, privileged `reg`, recursive `Remove-Item`), firing the background Windows beep + `Alarm01.wav` alert, and recording `alarm_c_drive_attempt` / `denied_guardrail` in `logs/audit.jsonl` (noting that upstream host brokers such as `guardian_agent_3p_mcp_sensitive_info_policy` can still reject calls before `server.py` executes).
