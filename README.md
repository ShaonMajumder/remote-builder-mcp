# Robist Remote Builder MCP

A **remote Model Context Protocol (MCP)** server in Python (`FastMCP` / `Starlette` / `Uvicorn`) exposed over HTTPS via **Cloudflare Tunnel**, designed around a session-scoped **approved-workspace** security model. File reads, writes, edits, directory trees, virtual environments, PowerShell/CLI commands, and `pytest` runs are gated by persisted workspace approvals and audit logging.

---

## Core Design & Guardrails

* **Session-Scoped Workspace Approvals:** Tools such as `make_tree`, `read_file`, `write_file`, `edit_file`, `create_venv`, `run_command`, and `run_pytest` check persisted grants in `logs/approved_workspaces.json` (unless `BUILDER_REQUIRE_APPROVAL=false`).
* **`.gitignore` + Hidden + Symlink Filtering:** `make_tree` skips hidden entries (including `.git`), ignores symlinks that escape allowed roots, and applies ancestor/nested `.gitignore` rules (including negations and directory-only rules).
* **Command Denylist & Output Caps:** `run_command` blocks high-risk patterns (`rm -rf /`, `format`, `diskpart`, `shutdown`, `Invoke-WebRequest | iex`), enforces timeouts, and caps output bytes.
* **Auth & OAuth 2.1 / PKCE:** Supports static Bearer tokens (`MCP_AUTH_TOKEN`) and OAuth 2.1 endpoints (`/.well-known/oauth-authorization-server`, `/.well-known/oauth-protected-resource`, `/oauth/authorize`, `/oauth/token`).
* **Audit Trail:** Records tool decisions, target paths, approval IDs, and session IDs to `logs/audit.jsonl`.

---

## Important Caveats & Gemini Web Connector Gates

1. **Account & Rollout Gates:** Custom MCP connectors on Gemini web depend on account eligibility, feature flags, and workspace admin policies.
2. **Activity & Privacy Settings:** Keep required Gemini Apps Activity and connector permissions enabled if prompted.
3. **Multiple Permission Prompts in One Turn:** Gemini web prompts per tool invocation unless **Always allow** is chosen, and models may occasionally call `list_workspace_approvals` or invoke `make_tree` more than once when reconciling session/approval state.
4. **Never Expose Raw Localhost Without Auth:** Bind Uvicorn to `127.0.0.1` and terminate TLS through an authenticated tunnel (Cloudflare Tunnel + Bearer/OAuth + Access).

---

## Architecture Overview

```text
+-------------------------------------------------------------------+
|                        Gemini Web (Browser)                       |
|  - Prompts user for project spec & reviews tool confirmations     |
|  - Connects via HTTPS Streamable HTTP / MCP Client                |
+---------------------------------+---------------------------------+
                                  |  HTTPS (TLS 1.3 + Auth)
                                  v
+-------------------------------------------------------------------+
|                  Cloudflare Tunnel (cloudflared)                  |
|  - Public endpoint: https://builder-mcp.robist.com/mcp            |
|  - Optional Cloudflare Access / WAF rate limiting                 |
+---------------------------------+---------------------------------+
                                  |  127.0.0.1:8000
                                  v
+-------------------------------------------------------------------+
|             Remote Builder MCP (FastMCP + Starlette)              |
|  +------------------+  +-------------------+  +----------------+  |
|  | Auth & OAuth 2.1 |  | Workspace Gate    |  | Audit Logger   |  |
|  | (Bearer / PKCE)  |  | (approved_ws.json)|  | (audit.jsonl)  |  |
|  +--------+---------+  +---------+---------+  +-------+--------+  |
|           |                      |                    |           |
|           v                      v                    v           |
|  +-------------------------------------------------------------+  |
|  |         Workspace Sandbox & Tool Runner                     |  |
|  |  Default root: E:\localAI\agents\mcp_tools\...\workspaces |  |
|  |  - approve_workspace, list_workspace_approvals, revoke...   |  |
|  |  - make_tree (.gitignore + hidden + symlink guard)           |  |
|  |  - read_file, write_file, edit_file                         |  |
|  |  - create_venv, run_command, run_pytest                     |  |
|  +-------------------------------------------------------------+  |
+-------------------------------------------------------------------+
```

---

## Project Structure

```text
E:\localAI\agents\mcp_tools\remote-builder-mcp\
├── .env                          # Local runtime & tunnel config (gitignored)
├── .gitignore                    # Ignores workspaces/ (and repo ignore rules)
├── README.md                     # Updated project documentation
├── README-initial.md             # Original architecture notes
├── requirements.txt              # Python dependencies (mcp, starlette, uvicorn)
├── rotate_token.py               # Atomic .env secret/token rotation helper
├── run-tunnel.bat                # Windows Cloudflare Tunnel launcher
├── server.py                     # FastMCP + Starlette + Uvicorn entrypoint
├── start-mcp.bat                 # Windows launcher (.venv, deps, .env, HTTP/stdio)
└── logs/
    ├── approved_workspaces.json  # Persisted workspace approval grants
    └── audit.jsonl               # Append-only tool & approval audit log
```

---

## Tool Specifications

| Tool Name | Status | Scope / Gate | Purpose |
| :--- | :--- | :--- | :--- |
| `approve_workspace` | Implemented | Session / TTL / write flag | Grant and persist approval for a target directory |
| `list_workspace_approvals` | Implemented | Read-only | Inspect recorded approvals and expiration status |
| `revoke_workspace_approval` | Implemented | Approval ID | Immediately revoke an existing approval grant |
| `make_tree` | Implemented | Approved workspace (read) | Bounded tree excluding hidden, escaping symlinks, and `.gitignore` matches |
| `read_file` | Implemented | Approved workspace (read) | Read UTF-8 file contents |
| `write_file` | Implemented | Write-approved workspace | Create or overwrite a file |
| `edit_file` | Implemented | Write-approved workspace | Replace an exact text snippet in a file |
| `create_venv` | Implemented | Write-approved folder | Provision `.venv` inside a project folder |
| `run_command` | Implemented | Write-approved + denylist | Run PowerShell (Windows) or `/bin/sh` with timeout |
| `run_pytest` | Implemented | Approved folder (read) | Run `pytest -q` using `.venv` if present |

---

## Planned Future Update: Companion Browser & Asset Fetcher MCP

A planned companion MCP server (treated as a separate MCP service alongside `remote-builder-mcp`, optionally routed through the shared MCP gateway) will handle browser-assisted asset discovery and verified downloads for project workspaces—such as fetching 3D `.glb`/`.gltf` characters, textures, reference sheets, and SDK archives that cannot be retrieved directly from sandboxed file tools.

### Planned Capabilities
* **Chrome / Browser Navigation:** Controlled Chrome automation (e.g., Playwright/CDP or an existing authenticated/sandboxed profile) to navigate public asset pages, inspect license/CC0 metadata, and capture download URLs.
* **Project Asset Downloader:** Stage downloaded files directly into an approved target workspace (for example, `assets/character.glb`, textures, or fonts) with SHA-256 verification, MIME/extension checks, and size limits.
* **Session & Provenance Logging:** Record source URLs, license notes, and destination paths alongside `logs/audit.jsonl` so generated projects keep reproducible asset manifests.

### Proposed Security & Architecture Guardrails
* **Separate Trust Boundary:** Keep browser/network egress in its own MCP server process rather than expanding `run_command` or `write_file` with unrestricted internet scraping.
* **Domain Allowlists & SSRF Blocks:** Restrict fetches to approved asset hosts/CDNs, block private/loopback IP ranges, and require human confirmation for authenticated sessions or binary drops.
* **Workspace Approval Gating:** Require an active workspace approval grant (and write permission) before writing downloaded assets into a project directory.

---

## Quickstart

### 1. Prerequisites

* **Python 3.12+** on Windows
* **Cloudflare Tunnel** (`cloudflared`) routing to `http://127.0.0.1:8000`

### 2. Configure `.env`

Ensure `.env` sets your host, port, workspace root, and credentials:

```env
BUILDER_MCP_HOST=127.0.0.1
BUILDER_MCP_PORT=8000
BUILDER_WORKSPACE_ROOT=E:\localAI\agents\mcp_tools\remote-builder-mcp\workspaces
BUILDER_AUDIT_LOG_PATH=E:\localAI\agents\mcp_tools\remote-builder-mcp\logs\audit.jsonl
BUILDER_REQUIRE_APPROVAL=true
```

### 3. Start the Server & Tunnel

```bat
rem Streamable HTTP mode (default, for Cloudflare Tunnel / remote MCP)
start-mcp.bat

rem Stdio mode (for local MCP clients)
start-mcp.bat stdio

rem Cloudflare Tunnel
run-tunnel.bat
```

### 4. Health Check & Connect

* Local health check: `GET http://127.0.0.1:8000/healthz`
* Connect Gemini web to `https://builder-mcp.robist.com/mcp` and approve your target directory before running file or build tools.

---

## Verification Checklist

* \[ \] `make_tree` excludes hidden files, escaping symlinks, and `.gitignore`-matched entries.
* \[ \] Workspace approvals persist in `logs/approved_workspaces.json` and can be revoked.
* \[ \] `/healthz` returns `200 OK` with expected paths and auth flags.
* \[ \] Denied commands do not execute subprocesses.
* \[ \] `logs/audit.jsonl` captures allow/deny decisions.