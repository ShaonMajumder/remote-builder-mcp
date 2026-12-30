# Robist Remote Builder -- Multi-Node Fleet Architecture

**Status:** Architecture proposal -- documentation only; no runtime implementation has been made.
**Date:** 2026-12-31
**Primary repository:** `E:\localAI\agents\mcp_tools\remote-builder-mcp`
**Public MCP endpoint:** `https://builder-mcp.robist.com/mcp`

## 1. Executive summary

Introduce a secure **hub-and-spoke workstation fleet**. The existing Remote Builder instance becomes the fleet control plane on the machine nicknamed `main-node`. Every participating computer runs a small Robist Node Agent. Agents discover the main node on the local network, authenticate, register their device identity, and maintain an outbound control connection.

The main node owns the node registry, pairing approvals, policy, audit trail, and fleet dashboard. It is the only machine that needs a Cloudflare Tunnel. Other nodes do not need public IP addresses, inbound firewall rules, or their own tunnels.

The system should feel automatic after a one-time trust decision:
1. Install/launch the Node Agent on a new computer.
2. The agent discovers a main node on the LAN, or uses the configured Cloudflare relay URL if LAN discovery is unavailable.
3. The main dashboard shows the computer as **Discovered -- approval required**.
4. An administrator approves it and assigns a nickname such as `gpu-node`.
5. The agent receives its own device certificate and policy, then appears as **Online**.
6. If it disconnects, the agent retries and the main node reconciles its state automatically.

**Important trust rule:** network discovery is not authorization. A device is never allowed to execute commands, read files, or become a trusted fleet member merely because it can broadcast a hostname or is visible on the LAN.

## 2. Current topology and target topology

### Current main node

| Property | Current value |
|---|---|
| Nickname (proposed) | `main-node` |
| Windows hostname | `DESKTOP-G0A9G70` |
| Repository | `E:\localAI\agents\mcp_tools\remote-builder-mcp` |
| Public MCP URL | `https://builder-mcp.robist.com/mcp` |
| Public ingress | Cloudflare Tunnel -> local MCP service |
| Local dashboard | Existing Tkinter tray dashboard in `src/remote_builder_mcp/tray_dashboard.py` |

### Initial fleet

| Nickname | Windows hostname | Intended role |
|---|---|---|
| `main-node` | `DESKTOP-G0A9G70` | Control plane, MCP gateway, policy, dashboard, Cloudflare Tunnel |
| `gpu-node` | `DESKTOP-B17NF50` | GPU/compute workstation |
| `work-laptop` | `DESKTOP-RU4STFC` | General development workstation |

Nicknames are user-editable labels, not identities. Hostnames are display metadata and may change. Every device must have an immutable generated `node_id` and a cryptographic key pair.

### Target topology

```text
                 ChatGPT / IDE / MCP Client
                            |
                 HTTPS + MCP OAuth 2.1
                            |
             builder-mcp.robist.com/mcp
                            |
                    Cloudflare Tunnel
                            |
             +--------------v---------------+
             | MAIN NODE: DESKTOP-G0A9G70   |
             | nickname: main-node          |
             |                              |
             | Remote Builder MCP           |
             | Fleet Control Plane          |
             | Node Registry + Policy       |
             | Pairing / Certificate CA     |
             | SQLite + Audit               |
             | Existing Tray Dashboard      |
             +---------+--------------------+
                       |
           +-----------+--------------------+
           |                                |
      LAN preferred                    Cloud relay fallback
      outbound WSS                     outbound WSS
           |                                |
   +-------v----------+             +-------v----------+
   | GPU NODE         |             | WORK LAPTOP      |
   | DESKTOP-B17NF50  |             | DESKTOP-RU4STFC  |
   | nickname gpu-node|             | work-laptop      |
   | Node Agent       |             | Node Agent       |
   | local executor   |             | local executor   |
   +------------------+             +------------------+
```

The main node is the single authority. A spoke node never becomes a second control plane and never needs to expose an inbound service to the internet.

## 3. Components and responsibilities

### 3.1 Main Node Control Plane

Add a Fleet Manager subsystem to the existing Remote Builder server. It should own:

- **Node Registry:** stable node IDs, nicknames, hostnames, OS/build metadata, public keys, last-seen time, connection path, capabilities, and lifecycle status.
- **Discovery Coordinator:** accepts LAN discovery announcements and authenticated agent registration requests.
- **Pairing Service:** creates short-lived enrollment challenges and records explicit administrator approval.
- **Device Certificate Authority:** issues and revokes per-node client certificates after successful pairing.
- **Connection Manager:** tracks live agent sessions, heartbeats, reconnects, and duplicate connections.
- **Policy Engine:** decides which tools, workspaces, operations, and resource limits each node may receive.
- **Fleet RPC Router:** routes an authorized request to the selected node and returns a bounded result.
- **Audit Service:** records pairing, identity changes, connections, tool invocations, policy decisions, revocations, and recovery events.
- **Update Coordinator:** distributes signed agent releases and reports version compliance.

Keep the existing MCP endpoint and workspace approval security model. Fleet routing should be an additional authorization layer, not a bypass around workspace approvals.

### 3.2 Node Agent

Package a small Windows service/background process, with an optional tray status UI later. It should:

- Generate and protect a device key pair during first launch.
- Have a stable `node_id` independent of hostname or nickname.
- Discover the main node on the LAN.
- Pair only after a user/admin approval.
- Establish an outbound authenticated connection to the main node.
- Send heartbeats and capability/health metadata.
- Receive only authorized jobs and execute them within local policy.
- Return bounded output, exit status, and structured health.
- Reconnect after sleep, Wi-Fi changes, main-node restarts, or tunnel interruptions.
- Support graceful update, rollback, disable, and uninstall.
- Never accept unauthenticated inbound command requests.

The agent should run under a dedicated, least-privilege Windows account where practical. Avoid running as LocalSystem unless a documented capability truly requires it.

### 3.3 Existing Tray Dashboard

Extend the existing Tkinter `ttk.Notebook` dashboard rather than creating a separate management app. Add a **Nodes** tab alongside the existing Approvals & Permissions, Live Audit Log, and Workspaces tabs.

The Nodes tab is the fleet visibility and pairing surface. Keep current approval controls and write-lock behavior available. Fleet-level controls must not silently weaken per-workspace grants.

## 4. Identity model and naming

Use three separate concepts:

| Field | Example | Meaning |
|---|---|---|
| `node_id` | `node_01J... ` | Immutable generated device identity |
| `nickname` | `gpu-node` | Human-friendly unique name assigned by administrator |
| `hostname` | `DESKTOP-B17NF50` | OS-reported display metadata; may change |

Recommended identity record:

- `node_id`: UUIDv7 or another collision-resistant random identifier.
- `nickname`: normalized lowercase label, unique within the fleet; allow letters, digits, and hyphens.
- `hostname`, `username_hint`, `platform`, `agent_version`: informational metadata only.
- `public_key_fingerprint`: stable cryptographic identity fingerprint.
- `certificate_serial`, `certificate_expires_at`: current device credential metadata.
- `status`, `last_seen_at`, `last_ip`, `connection_path`: observed state.
- `capabilities`: administrator-visible, agent-reported capability list.
- `created_at`, `approved_at`, `revoked_at`: lifecycle timestamps.

Changing a nickname must not change the node ID or cryptographic identity. Renaming a Windows computer must not create a new trusted device. Reinstalling an agent should require recovery/re-pairing unless the existing protected key can be safely restored.

Initial mapping:

- `main-node` -> `DESKTOP-G0A9G70`
- `gpu-node` -> `DESKTOP-B17NF50`
- `work-laptop` -> `DESKTOP-RU4STFC`

## 5. Discovery and connectivity

Use a layered connection strategy. Discovery and transport are separate: discovery finds a possible main node; authentication proves that it is the expected main node.

### 5.1 LAN discovery

Preferred approach: mDNS/DNS-SD service advertisement, with a small UDP broadcast fallback for Windows networks where multicast discovery is unreliable.

Advertise a service such as:

- Service: `_robist-builder._tcp.local`
- Instance: `Robist Main Node`
- TXT metadata: protocol version, main-node ID, display nickname, LAN port, and a short-lived discovery nonce.
- Do not include access tokens, private keys, workspace paths, or sensitive machine details.

A signed discovery response should identify the main node's public-key fingerprint. Agents must validate the signature against a previously trusted identity or complete an explicit first-time pairing flow. A spoofed mDNS record or UDP beacon must never authorize pairing by itself.

Discovery should be scoped to the local subnet. Do not scan arbitrary IP ranges or attempt credential guessing. If multicast/broadcast is blocked by a router, VPN, Windows firewall, or VLAN boundary, offer manual pairing code / QR code and Cloudflare relay fallback.

### 5.2 Connection preference

1. **LAN direct:** agent opens an outbound TLS WebSocket (WSS) to the main node's private LAN address and advertised port. No inbound agent port is required.
2. **Cloudflare relay:** if LAN direct is unavailable, agent opens an outbound WSS connection to a dedicated authenticated relay route on `builder-mcp.robist.com`. The existing Cloudflare Tunnel on the main node carries the traffic to the local service.
3. **Manual recovery:** dashboard can display a one-time enrollment code/QR and a copyable relay URL for networks where discovery fails.

The agent should prefer LAN when a validated direct path is available and switch to the relay after a bounded connection timeout. It should periodically re-evaluate LAN reachability and move back to LAN without losing its node identity or queued state.

Do not expose the node agent's local executor or a listening command port to the LAN or public internet. All remote control flows should be initiated by the agent's outbound connection.

### 5.3 Suggested control channel

Use a persistent WebSocket over TLS for agent control and event delivery. Use a versioned, schema-validated message envelope with:

- protocol version and message type;
- request ID / correlation ID;
- node ID and connection ID;
- timestamp and nonce;
- payload size limit;
- replay protection;
- optional job deadline and cancellation ID.

Keep MCP Streamable HTTP as the client-facing protocol. Do not attempt to multiplex arbitrary MCP client sessions directly through the agent socket. The main node should translate approved fleet operations into bounded agent jobs and return structured MCP results.

## 6. Security architecture

Security must be enforced at several independent layers. Cloudflare is the public transport boundary, not the device authorization system.

### 6.1 Device identity and mutual authentication

- Generate an Ed25519 identity key pair (or a well-supported platform-backed equivalent) per node.
- Store private keys using Windows DPAPI/CNG or another OS-protected key store; never store plaintext private keys in the repository or a shared config file.
- After approval, issue a short-lived, rotatable client certificate from the main node's local CA.
- Require mutual TLS for agent-to-main control connections.
- Pin/validate the main node identity during enrollment to prevent a rogue LAN service from impersonating it.
- Support certificate rotation, immediate revocation, and a fleet-wide emergency credential reset.
- A copied installer must not contain a reusable fleet secret.

### 6.2 Pairing is an explicit trust ceremony

Recommended pairing flow:

1. New agent generates its own key pair and a one-time enrollment nonce.
2. It discovers the main node and sends a signed, minimal discovery/registration request.
3. Dashboard shows **Pending approval**, hostname, OS, local IP, agent version, key fingerprint, and discovery method.
4. Administrator checks the physical machine/fingerprint or confirms the one-time code shown locally on that machine.
5. Administrator assigns a nickname and an initial policy profile.
6. Main node issues the device certificate and records the approval event.
7. Agent connects with mTLS and transitions to **Online**.

Enrollment codes should be single-use, expire quickly (for example, five minutes), be high entropy, and be rate-limited. Bind the code to the pending node public key. Never use a permanent shared password or a hostname-only allowlist.

### 6.3 Authorization and least privilege

A paired device is not automatically authorized for every action.

- Default new-node policy: read-only metadata/health; no command execution and no workspace access.
- Grant capabilities per node and per operation (for example, health, file read, file write, command execution, GPU job submission).
- Workspace access remains scoped by the existing workspace approval ID, TTL, read/write flag, session binding, and revocation controls.
- A job must specify the target node ID, policy action, workspace approval, deadline, and audit correlation ID.
- Enforce command allowlists or reviewed task profiles for routine operations; keep arbitrary shell execution disabled unless explicitly granted.
- Support per-node write lock, global emergency write lock, revoke-node, revoke-all, and disconnect controls.
- Apply output limits, execution timeouts, concurrency limits, and cancellation.
- Never allow a spoke node to approve itself, alter main-node policy, issue certificates, or enroll another device.

### 6.4 Cloudflare and MCP boundary

- Keep the main MCP server bound to loopback as it is today.
- Keep Cloudflare Tunnel token in the main node's local, gitignored secret configuration.
- Protect the public MCP endpoint with the existing MCP OAuth 2.1/PKCE and appropriate Cloudflare Access policy.
- Put agent relay routes behind a separate machine-authenticated flow (mTLS/device certificate), not the human MCP bearer token.
- Do not reuse a user's MCP OAuth access token as an agent credential.
- Apply rate limits and request-size limits at the edge and application layers.
- Do not publish the node enrollment endpoint as an unauthenticated general-purpose API.
- Keep health/discovery responses minimal; do not leak local paths, usernames, workspace lists, or secrets.

### 6.5 Audit and incident response

Record append-only structured events for: discovery, pairing requested/approved/denied, nickname changes, certificate issuance/rotation/revocation, connect/disconnect, LAN/relay path switch, heartbeat timeout, job dispatch/completion/failure/cancel, approval checks, policy denials, agent update, and emergency lock.

Every fleet job must be attributable to the requesting MCP session/user, target node, workspace approval, and policy decision. Provide a one-click **Revoke Node** action that invalidates credentials and closes the active connection. Preserve audit history after revocation.

## 7. Node lifecycle and self-recovery

Use an explicit state machine. The dashboard should display the state and last transition reason.

| State | Meaning | Expected behavior |
|---|---|---|
| `UNREGISTERED` | Agent installed but not paired | Discover main node and request pairing |
| `DISCOVERED` | Main node found | Validate identity; submit pending enrollment |
| `PENDING_APPROVAL` | Waiting for administrator | Retry status check; do not execute jobs |
| `PAIRING` | Approval granted, credentials being issued | Complete certificate enrollment |
| `ONLINE_LAN` | Authenticated direct LAN session | Heartbeat and receive authorized jobs |
| `ONLINE_RELAY` | Authenticated Cloudflare relay session | Same policy as LAN; higher latency |
| `DEGRADED` | Connected but unhealthy/old agent/version | Report diagnostics; restrict risky jobs if needed |
| `OFFLINE` | No heartbeat / connection | Retry with backoff; retain identity |
| `REVOKED` | Main node revoked device | Stop jobs, erase active credentials, require re-enrollment |
| `UPDATING` | Signed update in progress | Drain jobs, update, health-check, rollback on failure |

### Recovery rules

- Use exponential reconnect backoff with jitter, capped at a reasonable interval (for example, 60 seconds).
- Re-resolve the main node after network changes, DHCP address changes, Wi-Fi roam, VPN transitions, sleep/resume, or DNS changes.
- Try LAN first, then relay; periodically test whether LAN has become available again.
- Send a heartbeat every 15-30 seconds; mark the node stale only after a configurable missed-heartbeat threshold.
- Use idempotent job IDs and deduplication so reconnects do not accidentally run the same command twice.
- Do not replay expired jobs or jobs whose authorization/approval is no longer valid.
- On main-node restart, agents reconnect automatically. Main node reloads registry/policy from durable storage and revalidates certificates and node status.
- On main-node offline, spokes must fail closed: no new remote jobs, no local privilege escalation, no implicit offline authorization.
- Queue only bounded telemetry/status events while disconnected. Do not queue arbitrary commands for later execution.
- On agent crash, Windows Service Control Manager restarts it with bounded restart policy. Repeated crash loops move it to **Degraded** and surface diagnostics.
- On certificate expiry, renew over an authenticated session before expiry. If renewal fails, require admin recovery; never fall back to unauthenticated mode.

## 8. Existing Tray Dashboard -- Nodes tab

The existing tray dashboard already has a Tkinter Notebook and SQLite-backed approvals/audit views. Add a **Nodes** tab to that notebook.

### 8.1 Node table

Suggested columns:

| Column | Example |
|---|---|
| Status | Online (LAN) |
| Nickname | gpu-node |
| Hostname | DESKTOP-B17NF50 |
| IP / Path | 192.168.1.42 | LAN |
| OS / Agent | Windows 11 | 1.0.0 |
| Capabilities | GPU, Python, Docker |
| Last seen | 5 seconds ago |
| Trust | Approved |

### 8.2 Dashboard actions

- Approve / deny pending device.
- Assign or rename nickname.
- View identity fingerprint and pairing details.
- Inspect capabilities and resource health.
- View connection path (LAN / Cloudflare relay), IP, latency, and last heartbeat.
- Open node details: workspaces, grants, recent jobs, audit events, agent version.
- Grant/revoke node capabilities and workspace access.
- Toggle node read-only mode / write lock.
- Disconnect, revoke, or re-pair a node.
- Copy enrollment link/code and download URL.
- Trigger safe health check and signed agent update.
- Filter by Online, Pending, Offline, Degraded, and Revoked.

Use visible state labels and clear confirmation dialogs for destructive actions. Do not make a single click silently grant shell access.

### 8.3 Dashboard status summary

The tray tooltip/status summary should include fleet counts, e.g. `Main: ONLINE | Nodes: 2 online / 1 pending | Write lock: OFF`. A red state should indicate main MCP/control-plane failure; amber should indicate pending approval, stale/degraded nodes, denials, or write lock. Do not mark a node online solely because a discovery beacon was received.

## 9. Node installer and download experience

Provide a simple download/onboarding page on the existing public domain, for example:

- `https://builder-mcp.robist.com/nodes` -- overview and download page.
- `https://builder-mcp.robist.com/nodes/download/windows-x64` -- signed Windows installer.
- `https://builder-mcp.robist.com/nodes/pair` -- pairing instructions and optional one-time enrollment flow.

These are proposed routes, not existing live URLs.

### First-time user flow

1. User opens the node download page on the target computer.
2. Page explains that the installer connects to a trusted Robist main node and that installation alone does not grant remote control.
3. User downloads the signed installer and verifies publisher/signature/version.
4. Installer installs the agent and starts it as a Windows service (or asks whether to start it).
5. Agent generates its identity locally and starts LAN discovery.
6. If it finds a main node, it shows the discovered nickname and asks the user to confirm the target main node or enter a one-time pairing code.
7. Main dashboard displays the pending device.
8. Admin approves, assigns a nickname, and selects a restrictive initial policy.
9. Agent receives its certificate and connects.
10. Dashboard reports **Online (LAN)** or **Online (Relay)** and shows a health summary.

If no main node is found, the agent displays a concise troubleshooting screen with:
- main-node nickname and expected hostname;
- manual relay URL;
- one-time pairing code input;
- firewall/network discovery guidance;
- a diagnostics bundle option that excludes secrets.

### Installer integrity and updates

- Sign installers and update manifests with a release signing key kept offline or in a protected signing system.
- Agent verifies signature and hash before installation/update.
- Use versioned immutable release artifacts and a rollback-capable update process.
- Never execute an installer downloaded from a mutable, unsigned URL.
- Installer must not embed the Cloudflare Tunnel token, MCP OAuth secret, CA private key, or a shared enrollment secret.
- Provide clear uninstall and credential-revocation behavior.

## 10. MCP integration and how an AI client uses the fleet

Keep the existing MCP connection as the single client entry point:

`https://builder-mcp.robist.com/mcp`

The user connects their MCP-compatible client to the main node using the existing OAuth 2.1/PKCE authentication flow. They do not separately connect every GPU/laptop node as an MCP server.

### Proposed fleet MCP tool surface

Exact tool names and schemas should be finalized during implementation. Candidate tools:

| Tool | Purpose | Default access |
|---|---|---|
| `list_nodes` | List approved nodes and status | Read-only |
| `get_node_info` | Inspect a node's identity, capabilities, and health | Read-only |
| `request_node_pairing` | Create/inspect a short-lived pairing challenge | Admin-gated |
| `rename_node` | Assign nickname | Admin-gated |
| `revoke_node` | Revoke device identity and active session | Admin-gated |
| `node_health_check` | Run a bounded health probe | Read-only |
| `list_node_workspaces` | List only policy-visible workspace roots | Read-only |
| `node_make_tree`, `node_search_files`, `node_read_file` | Remote file inspection | Workspace approval |
| `node_write_file`, `node_apply_diff` | Remote file mutation | Write approval |
| `node_run_command`, `node_run_pytest` | Remote execution/testing | Explicit execution grant |

Every node-targeted tool must require an explicit `node_id` (or a nickname that resolves unambiguously to one). Never silently route to whichever machine happens to be online. Return the resolved nickname, hostname, and node ID in the result so the caller can verify the target.

The main node must enforce the same path normalization, symlink protections, .gitignore rules, command restrictions, timeouts, output limits, write lock, approval TTL, and audit requirements on the remote node. The node agent should independently enforce local policy too; do not rely exclusively on the main node.

### User interaction example

- User: "Run the test suite on gpu-node."
- MCP resolves `gpu-node` to its immutable node ID.
- Main node checks that the node is approved and online, that the requesting session has permission, and that the selected workspace has a valid grant.
- Main node dispatches a signed, bounded job to that node.
- Agent verifies job signature, expiry, node target, policy, and workspace scope before execution.
- Result returns with node identity, command/test summary, exit code, duration, and audit ID.

For ambiguous requests ("run it on the laptop"), ask which node. For offline nodes, report offline status and do not silently run the task on main-node.

## 11. Data model proposal

Store fleet state in the existing SQLite database initially, with schema migrations and transactional updates. Keep device private keys out of SQLite.

Suggested tables:

- `fleet_nodes`: node ID, nickname, hostname, platform, public key, fingerprint, certificate metadata, status, capabilities JSON, first/last seen, approval/revocation timestamps.
- `fleet_pairing_challenges`: challenge ID, node public key, nonce/code hash, expiry, attempts, status, created/approved timestamps.
- `fleet_node_connections`: connection ID, node ID, path, remote address, connected/last heartbeat timestamps, agent version, state.
- `fleet_node_policies`: node ID, policy version, allowed capabilities, concurrency/limits, read-only/write-lock flags.
- `fleet_jobs`: job ID, node ID, requesting session/user, workspace approval ID, action, payload hash, status, deadline, result summary, audit ID.
- `fleet_certificates`: serial, node ID, issued/expiry/revocation timestamps and status; private CA key remains outside the database.
- `fleet_events`: append-only lifecycle and security events, correlated with existing audit events.

Use foreign keys, unique constraints on normalized nickname and public-key fingerprint, indexes on status/last-seen, bounded retention for high-volume telemetry, and migrations with backup/rollback. Preserve existing workspace approvals and audit tables; do not repurpose or weaken them.

## 12. Failure scenarios and expected behavior

| Scenario | Expected behavior |
|---|---|
| Node joins same LAN | Discovery appears as pending; no execution until approved |
| LAN discovery blocked | Manual code or configured relay URL |
| Main node IP changes | Agent re-discovers; validates main identity; reconnects |
| Wi-Fi disconnects / laptop sleeps | Agent backs off, resumes discovery and reconnects |
| LAN path fails | Switch to authenticated Cloudflare relay |
| LAN becomes available again | Validate direct path and switch back |
| Main server restarts | Agents reconnect; registry and policy reload from SQLite |
| Main node is offline | Spokes fail closed; no new jobs execute |
| Agent process crashes | Service restarts; dashboard marks degraded/offline until heartbeat |
| Agent certificate revoked | Connection rejected; node shown as revoked |
| Duplicate hostname | Separate node IDs; admin assigns distinct nicknames |
| Nickname collision | Reject or prompt for a unique nickname |
| Malicious device broadcasts beacon | Show untrusted discovery only; require explicit pairing |
| Stolen node/laptop | Revoke certificate, disconnect, invalidate grants, retain audit trail |
| Agent update fails | Roll back to last verified version; report degraded state |

## 13. Implementation phases

This is a staged plan; this document does not implement any of these items.

### Phase 0 -- Design and threat-model sign-off
- Confirm the main-node authority model, trust ceremony, node identity, and threat boundaries.
- Choose LAN discovery library and Windows service packaging strategy.
- Define protocol versioning, certificate lifecycle, and database migration plan.
- Decide which capabilities are allowed in the first release.

### Phase 1 -- Identity and registry
- Add SQLite migrations and registry APIs.
- Implement node identity generation and secure local key storage.
- Add pending/approved/revoked lifecycle and nickname management.
- Add dashboard Nodes tab with simulated/local registry data first.

### Phase 2 -- LAN discovery and pairing
- Implement mDNS discovery and signed beacon validation.
- Add one-time pairing challenge and dashboard approval.
- Issue per-node certificates and establish mTLS.
- Verify no commands can execute before approval.

### Phase 3 -- Agent control channel
- Implement outbound WSS, heartbeat, state machine, reconnect backoff, LAN/relay selection.
- Add health/capability reporting and safe job protocol.
- Add cancellation, deadlines, deduplication, output caps, and audit correlation.

### Phase 4 -- MCP routing
- Add node inventory and health MCP tools.
- Add remote file/test/command tools only after policy parity and security review.
- Require explicit node target and workspace grants.
- Add per-node and global kill switches.

### Phase 5 -- Installer, download page, updates
- Build signed Windows installer and release manifest.
- Add download/onboarding page and manual pairing instructions.
- Implement signed updates, rollback, uninstall, and credential cleanup.

### Phase 6 -- Resilience and security hardening
- Test sleep/resume, DHCP changes, network isolation, firewall blocks, tunnel failure, main restart, certificate revocation, duplicate identity, and malicious discovery.
- Conduct threat review and penetration testing before enabling remote command execution by default.

## 14. Acceptance criteria

The fleet is ready for a limited production rollout only when:

1. A new node is discoverable on the same LAN within a short, configurable interval.
2. Discovery never grants trust or command execution.
3. An administrator can approve the node and assign a nickname without editing config files.
4. Node identity remains stable across hostname/IP changes and service restarts.
5. LAN direct connection works without inbound ports on the spoke.
6. Relay fallback works through the main node's existing Cloudflare Tunnel.
7. Agents automatically reconnect after sleep, Wi-Fi changes, DHCP changes, and main service restarts.
8. Revocation immediately prevents new jobs and terminates active sessions.
9. No job runs without explicit node authorization and valid workspace/action policy.
10. MCP results always identify the actual target node.
11. Existing workspace approvals, audit log, OAuth, write lock, and local MCP behavior continue to work.
12. Signed installer and update verification reject tampered artifacts.
13. Dashboard clearly distinguishes discovered, pending, online, degraded, offline, and revoked states.
14. A security test confirms that spoofed LAN discovery, replayed enrollment codes, stolen expired certificates, and duplicate node names cannot gain unauthorized access.

## 15. Operator quick guide (planned behavior)

### Connect a new computer

1. On the new computer, open `https://builder-mcp.robist.com/nodes`.
2. Download and verify the signed Robist Node Agent installer.
3. Install and start the agent.
4. Keep the computer on the same LAN as `main-node`, or enter the one-time pairing code / relay URL shown by the main dashboard.
5. On `main-node`, open the Robist Remote Builder tray dashboard -> **Nodes**.
6. Review the pending computer and verify its pairing code/fingerprint.
7. Approve it, assign a nickname (for example, `gpu-node`), and leave the initial policy read-only.
8. Confirm that the status changes to **Online (LAN)** or **Online (Relay)**.
9. Grant workspace and execution permissions only when needed.

### Connect an MCP client

1. Open the MCP client/IDE connector settings.
2. Add the main endpoint: `https://builder-mcp.robist.com/mcp`.
3. Complete the configured OAuth 2.1/PKCE sign-in.
4. Start a fresh MCP session if the client has cached an older tool list/schema.
5. Use `list_nodes` to inspect approved nodes, then target a node explicitly in fleet operations.

### If a node does not appear

1. Confirm the Node Agent service is running on the target PC.
2. Confirm both machines are on a network that permits local discovery (same VLAN/subnet where possible).
3. Check Windows Firewall for the narrowly scoped discovery rule; do not disable the firewall.
4. Try the one-time pairing code or relay URL.
5. Inspect agent diagnostics and main-node dashboard logs.
6. Confirm the main node is online and the Cloudflare Tunnel is healthy.
7. If the device was revoked, use the explicit re-pair flow; do not copy another node's private key or identity files.

### If a node is compromised or lost

1. In Nodes tab, choose **Revoke Node** and confirm.
2. Main node revokes its certificate, closes the active session, and blocks queued jobs.
3. Revoke any associated workspace grants and review recent audit events.
4. Rotate credentials if the main node or its CA material may be compromised.
5. Reinstall/re-pair the device only after the incident is resolved.

## 16. Design decisions and open questions

Recommended defaults:
- Main node is the only public ingress and authority.
- Spoke agents use outbound-only WSS with mTLS.
- LAN direct is preferred; Cloudflare relay is fallback.
- Discovery is mDNS with optional UDP fallback.
- Pairing always requires an explicit admin action.
- New nodes start read-only and receive no workspace grants.
- Node nickname is mutable; node ID and device key are immutable.
- SQLite is sufficient for the first fleet size; use migrations and backups.
- Existing tray dashboard is extended; no separate fleet UI for v1.

Decisions to confirm before implementation:
- Should the Node Agent be a Windows service only, or a service plus optional tray UI?
- Which operations should be supported in the first release: health only, file read, tests, or command execution?
- Should relay fallback be enabled automatically, or require the user to opt in during pairing?
- Should the installer be distributed as MSI or signed EXE?
- Should the main node be allowed to execute fleet jobs against itself through the same router, so `main-node` and spokes share one consistent MCP tool contract?

---

**Implementation boundary:** This file is an architecture and operator-flow proposal only. No node agent, discovery listener, database migration, MCP tool, dashboard tab, download page, installer, or network service has been implemented by this documentation task.
