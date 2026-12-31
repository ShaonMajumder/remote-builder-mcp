# Robist Remote Builder -- Multi-Node Fleet Architecture

**Status:** Phases 1â€“3 and Phase 4Aâ€“4D are implemented in code. Phase 5 includes coordinator-signed worker drain, signed targeted agent update/rollback, revoked-node fresh-identity re-pair, local credential cleanup, coordinator-authorized remote uninstall, proactive worker certificate renewal/expired-certificate relay recovery, and dashboard certificate lifecycle visibility. Enrollment fails closed on unreadable/malformed DPAPI device keys without overwriting them. Coordinated worker device-key rotation is implemented: old/new dual proof, pending certificate staging, proof-only new-key commit, coordinator-first promotion and retry-safe worker promotion. Node CA rollover, dashboard-guided damaged-identity recovery, update diagnostics/support bundle and physical acceptance remain pending. Phase 6 security/resilience acceptance is pending. Physical LAN/relay and GPU-worker acceptance, production Authenticode signing and independent security review remain release gates. Writable remote execution remains disabled; Phase 4C is exact-executable, read-only AppContainer execution only.
**Last reviewed:** 2026-12-31
**Primary repository:** `E:\localAI\agents\mcp_tools\remote-builder-mcp`
**Existing MCP endpoint:** `https://builder-mcp.robist.com/mcp`

## Current implementation status (source of truth)

The repository already contains the Phase 1 main-node foundation:
- Persistent local main-node identity and SQLite fleet registry.
- Main PC inventory, hardware snapshot, local-worker status and local health check.
- `list_nodes`, `get_node_info`, and `node_health_check` MCP tools.
- Nodes tab in the existing Tkinter tray dashboard.
- Existing `start.bat`, MCP endpoint, workspace approval checks and write lock remain the operating foundation.

The main PC remains the only MCP endpoint and authorization control plane. Secondary agents provide authenticated connectivity, signed telemetry, explicitly granted file operations, controlled read-only executable jobs and constrained ComfyUI workloads. Phase 2 provides protected coordinator/Node CA identities, signed invitations, proof-of-possession, approval, worker certificates, packaged service and installer. Phase 3 provides persistent authenticated LAN mTLS and signed HTTPS relay heartbeats. Phase 4A adds worker-signed hardware/health telemetry; Phase 4B adds coordinator-signed, workspace-confined file operations with worker-signed results; Phase 4C adds separate execution grants and no-capability AppContainer jobs; Phase 4D adds fresh GPU scheduling, session-owned reservations and an allowlisted signed ComfyUI workflow lifecycle. Relay connections traverse the existing HTTPS tunnel and use end-to-end signed application messages; do not claim TLS client-certificate authentication through Cloudflare edge termination. Unrestricted shell commands and writable remote execution remain disabled.

### What remains

| Architecture phase | Status |
|---|---|
| Phase 0 â€” Architecture and security contract | Documented |
| Phase 1 â€” Main-node foundation | Implemented |
| Phase 2 â€” Coordinator identity, Node CA, installer and service | Implemented in code; production Authenticode signing and physical service acceptance pending |
| Phase 3 â€” LAN discovery and authenticated relay | Implemented in code â€” mDNS, TLS 1.3 mTLS and signed HTTPS relay heartbeat; physical network acceptance pending |
| Phase 4A â€” Signed hardware and health telemetry | Implemented in code; physical worker validation pending |
| Phase 4B â€” Remote file operations | Implemented in code â€” physical LAN/relay acceptance pending |
| Phase 4C â€” Controlled remote execution | Implemented in code â€” exact-executable, read-only AppContainer jobs; writable writeback and physical acceptance pending |
| Phase 4D â€” GPU workload orchestration | Implemented in code â€” physical GPU-worker/ComfyUI acceptance pending |
| Phase 5 â€” Updates, revocation and recovery | Partial â€” signed drain/update/rollback, revoked-node re-pair, local cleanup, remote uninstall, worker certificate renewal/recovery, certificate lifecycle visibility and coordinated device-key rotation implemented; Node CA rollover, dashboard-guided damaged-identity recovery and update diagnostics/support bundle remain pending |
| Phase 6 â€” Security acceptance tests | Pending |

**Implementation rule:** the main PC is the control plane. Every fleet-management action must be initiated, authorized, observed and audited from the main PC's existing dashboard or MCP endpoint. Secondary PCs run only a lightweight agent and never require their own MCP server, Cloudflare Tunnel, manual network configuration or separate management dashboard. The main PC must remain a fully usable local worker.

**Current implementation increment:** Phase 4D adds a constrained ComfyUI workflow lifecycle to the Phase 4Aâ€“4C fleet foundation. Approved templates use a fixed built-in node/input allowlist and explicit parameter bindings; jobs require a live session-owned GPU reservation and workspace approval. The coordinator signs node-bound task envelopes, verifies worker-signed progress/results, and enforces bounded image artifacts. The worker only calls its own loopback ComfyUI API. Phase 4C remains read-only AppContainer execution with exact executable allowlists; writable workspace execution is intentionally rejected. Physical worker and GPU validation remain release gates.

**Current implementation increment â€” Phase 5 drain, updates, remote uninstall and certificate renewal:** Worker revocation returns a coordinator-signed drain command on the next authenticated heartbeat. The main PC can also request `uninstall_fleet_node` with explicit `UNINSTALL` confirmation; this first revokes the worker and queues a durable control request. On its next authenticated heartbeat, the worker receives a coordinator-signed `remote_uninstall` command, cancels active execution/ComfyUI work, persists the revoked state and launches a separate elevated cleanup helper. The helper disables service recovery, stops/deletes the service, waits for the agent process to exit, then removes the application and machine/user identity files. Offline workers remain revoked and receive the command if they reconnect. Worker certificates renew proactively 30 days before expiry using a retry-safe pending-certificate exchange; expired credentials recover over HTTPS relay only after fresh device-key proof, with no work or telemetry accepted on that recovery heartbeat. Enrollment refuses to overwrite an unreadable or malformed existing DPAPI device key and preserves the node ID; recovery requires restoring the original Windows DPAPI context or coordinator revocation followed by the existing approved fresh-pairing flow. Coordinated worker device-key rotation is implemented and tested. Node CA rollover and dashboard-guided damaged-identity recovery remain unimplemented. Physical installed-worker acceptance and production signing remain release gates.

---

## 1. Product promise: install, pair, done

The architecture must be designed around a frictionless user experience, not around making users operate a distributed system.

> **One main MCP. Multiple invisible workers. One unified experience.**

The user should never have to understand node discovery, IP addresses, ports, certificates, tunnels, Python, Git, environment variables, or service supervision.

### The entire setup experience

| Computer | User action | Result |
|---|---|---|
| Main PC -- `DESKTOP-G0A9G70` | Double-click existing `start.bat` | Main MCP, coordinator, local execution and Cloudflare connectivity start |
| New PC -- `DESKTOP-B17NF50` | Double-click `RobistNodeSetup.exe` | Agent installs, discovers the main PC and requests pairing |
| Main PC | Click **Approve** once in Nodes dashboard | New PC becomes a trusted, available worker |
| Every PC | No further setup | Agent starts with Windows, reconnects and updates automatically |

The only recurring human security action is approving a genuinely new device. Windows may show its normal UAC prompt when the installer needs permission to install a background service; this is an operating-system permission prompt, not a configuration wizard.

### Non-negotiable UX requirements

1. Keep the existing main-PC `start.bat` workflow. Do not require the owner to reinstall the main MCP or migrate it into a Windows service.
2. Ship exactly one secondary-node installer: `RobistNodeSetup.exe`.
3. A secondary PC runs a lightweight Robist Node Agent, **not another MCP server**.
4. The installer contains no Python, Git, API key, Cloudflare token, fleet-wide secret, or manually editable configuration requirement.
5. Main-node discovery and connection selection are automatic: LAN first, authenticated relay fallback.
6. A new device cannot execute anything until the main PC explicitly approves it.
7. After approval, startup, reconnect, health reporting, and signed updates happen without user interaction.
8. Keep one MCP endpoint and one Nodes dashboard for the entire fleet.

If an exceptional condition needs user attention, show one actionable status and a clear recovery action. Never expose infrastructure configuration as the normal workflow.

---

## 2. The user journey

### 2.1 Starting the main PC

**User action:** double-click the existing `start.bat`.

The main launcher remains the single entry point. It should start or supervise the existing MCP server and the fleet coordinator, bring up the existing tray dashboard, and ensure the configured Cloudflare Tunnel is available. The main PC also remains a usable execution node.

- No new main-PC installer or service migration is required.
- Existing MCP URL, OAuth configuration, workspace approvals, write lock, and local workflows remain intact.
- Starting the launcher again should not create duplicate coordinators, listeners, or tunnels.
- If a fleet component is unavailable, the dashboard should show a useful degraded state while preserving ordinary local MCP functionality wherever safe.

The main computer is both the **coordinator** and a **worker for its own local workspaces**. It does not need a separately installed secondary agent.

### 2.2 Adding a computer from the main dashboard

On the main PC:

1. Open the existing Robist tray dashboard.
2. Open **Nodes**.
3. Click **Add Computer**.
4. Optionally choose a suggested role/policy, such as GPU workstation or development laptop.
5. Click **Create installer** and download `RobistNodeSetup.exe`.

The dashboard currently exports a short-lived, single-use enrollment invitation JSON. The operator transfers that JSON together with the separately built installer to the secondary PC; the installer asks the operator to enter the coordinator fingerprint displayed on the main dashboard. Per-invitation installer bundling and production Authenticode signing remain release work.

The installer can be a common signed executable with a small signed per-invitation bootstrap payload. It does not need a unique compiled binary for every computer.

The invitation:
- identifies the intended coordinator;
- expires quickly (recommended: 10-15 minutes);
- is single-use and rate-limited;
- permits a device to request enrollment only;
- does **not** approve the device or grant execution access;
- is not a reusable node credential or a substitute for a device private key.

The dashboard shows the invitation expiry and whether the installer has been used. An expired invitation can be regenerated with one click.

### 2.3 Installing on the new computer

On `DESKTOP-B17NF50` or another Windows PC:

1. Download/copy the installer created by the main dashboard.
2. Double-click `RobistNodeSetup.exe`.
3. Accept the normal Windows UAC prompt if service installation requires elevation.
4. Wait for **Connected to main PC -- waiting for approval**.

There is no terminal, Python setup, Git clone, IP entry, port configuration, certificate handling, API key, or environment-variable editing.

The installer/agent automatically:

1. Opens the exported invitation and asks the operator to verify the coordinator SHA-256 fingerprint shown on the main dashboard.
2. Validates the coordinator certificate fingerprint and signed invitation.
3. Generates a unique device key pair locally; the private key never leaves the new PC.
4. Sends the signed enrollment request and waits for approval on the main dashboard.
5. After approval, validates the signed provisioning envelope and worker certificate.
6. Migrates the device key from user DPAPI to machine-scope DPAPI and installs the Windows service.
7. Discovers the main node over mDNS and opens a TLS 1.3 mTLS connection; if LAN is unavailable, uses signed HTTPS relay heartbeats.
8. Reports health/connection status and accepts only coordinator-signed, separately granted, exact-executable read-only jobs in the AppContainer. Unrestricted shell execution and workspace writes remain disabled.

If discovery fails, the agent continues retrying in the background and uses the relay path when available. A normal user should not need to troubleshoot this. A small optional status window may say **Finding main PCâ€¦** or **Waiting for approval**; it must not become a required setup wizard.

### 2.4 Approve once on the main PC

The Nodes dashboard displays a pending card:

**New computer detected -- approval required**

- Hostname: `DESKTOP-B17NF50`
- Suggested role: GPU workstation
- OS / agent version
- CPU, memory, GPU and VRAM
- Network path: LAN or relay
- Device-key fingerprint
- One-time verification phrase/code shown by the new PC, where available

Actions:
- **Reject**
- **Approve node**

Approval is the only required administrator action. The administrator may optionally edit the nickname and initial permission profile before approving.

On approval, the coordinator:
1. Records the approved node ID and public-key binding in its authoritative registry.
2. Signs the provisioning approval with its coordinator identity key.
3. Issues a node client certificate using its separate private Node CA signing key.
4. Assigns the initial least-privilege policy.
5. Sends the signed provisioning package to the worker.

The worker verifies the coordinator signature and certificate chain before installing the credential. It then reconnects using TLS 1.3 mutual authentication (mTLS). The dashboard changes the state to **Online (LAN)** or **Online (Relay)**.

### 2.5 Finished: normal daily operation

After approval:

- Windows starts the Robist Node Agent service automatically.
- The agent reconnects after network changes, sleep/resume, main-PC restarts, or tunnel interruptions.
- The agent reports hardware and health changes automatically.
- The main dashboard shows online/offline/degraded state and connection path.
- Signed updates are downloaded, verified, installed and health-checked automatically.
- No further installer run, terminal command, manual pairing, or MCP connector setup is needed.

The user can rename a node or change its policy from the main dashboard without changing its cryptographic identity.

### 2.6 Removing a computer

From **Nodes â†’ [computer] â†’ Remove / Revoke**:

1. Confirm the action.
2. Main coordinator revokes the device certificate and blocks its node ID.
3. Active sessions are closed and queued jobs are discarded.
4. Associated grants are reviewed/revoked according to the selected removal policy.
5. The agent receives a revocation notice if online and removes its active credentials; if offline, it is rejected on its next connection.
6. The Windows service can be uninstalled locally or by the main PC through `uninstall_fleet_node`; remote uninstall requires the exact confirmation `UNINSTALL`, revokes the node before delivery, and executes only after a coordinator-signed command is verified by the worker.

Uninstalling the agent must not silently remove the coordinator's audit history. Local uninstall stops/removes the service, deletes the Program Files app directory, and removes LocalAppData and ProgramData Robist NodeAgent state. Remote uninstall is initiated from the main PC using `uninstall_fleet_node(node_id, confirmation="UNINSTALL")`. The coordinator revokes credentials/grants/jobs/reservations first and queues a command for the worker's next authenticated heartbeat; the command is bound to the node ID and heartbeat nonce and signed by the coordinator identity key. The worker cancels active work, persists the revoked marker, stages the cleanup helper in a dedicated ProgramData directory with SYSTEM/Administrators-only ACLs and exits. The helper disables SCM recovery, stops/deletes the service, waits for the agent process to exit, then removes the Program Files app, ProgramData identity and per-user LocalAppData agent state. The coordinator audit history is retained. Offline workers remain revoked while the uninstall request waits for reconnection; remote uninstall cannot reach an offline computer until it reconnects. The coordinator tracks command sends, not verified uninstall completion: the worker exits and deletes its identity, so there is no post-removal device credential with which to acknowledge completion. Application file deletion is not forensic media sanitization.

---

## 3. What runs on each computer

The architecture is intentionally asymmetric.

| Component | Main PC | Secondary PC |
|---|---:|---:|
| Existing Remote Builder MCP server | Yes | **No** |
| Fleet coordinator / node registry | Yes | No |
| Cloudflare Tunnel | Yes | **No** |
| Robist Node Agent | Integrated local worker | Yes |
| Local execution | Yes | Yes, through agent |
| Hardware reporting | Yes | Yes |
| Local workspace access | Main-PC grants | Local workspace grants |
| Dashboard | Full Nodes dashboard | Optional lightweight tray status |
| Auto-start / reconnect | Main launcher and supervisor | Windows service |
| Certificate authority | Private Node CA | No |
| Public MCP endpoint | One | None |

A secondary node is an execution worker, not another MCP deployment. It does not expose an inbound command port, run a separate MCP server, or require its own Cloudflare Tunnel.

### Main PC

The existing `start.bat` remains the entry point. It starts the coordinator alongside the existing MCP stack and makes the local machine available through the same fleet routing contract.

### Secondary PC

The installer deploys only:
- the Robist Node Agent Windows service;
- its local DPAPI-protected device identity and public certificate chain;
- a small local policy/configuration store;
- bounded service recovery and agent logs;
- optional tray status UI (not required for operation).

The agent initiates all control connections outbound. It never accepts unauthenticated inbound execution requests.

---

## 4. One endpoint, one MCP connection

The MCP endpoint remains:

`https://builder-mcp.robist.com/mcp`

ChatGPT or another MCP client connects only to the main node. There is no separate MCP connector for `gpu-node`, `work-laptop`, or any future computer.

```text
ChatGPT / MCP Client
        |
        | Existing MCP + OAuth 2.1
        v
https://builder-mcp.robist.com/mcp
        |
        v
Cloudflare Tunnel
        |
        v
MAIN PC -- DESKTOP-G0A9G70
  - Existing Remote Builder MCP
  - Fleet coordinator and policy
  - Nodes dashboard
  - Local execution worker
  - Node registry and private Node CA
        |
        +------ authenticated worker channel ------ GPU PC
        |                                            - Robist Node Agent
        |                                            - ComfyUI / Local AI
        |                                            - GPU workloads
        |
        +------ authenticated worker channel ------ Work Laptop
                                                     - Robist Node Agent
                                                     - Development projects
                                                     - Local tools
```

The coordinator routes each explicitly targeted operation to the selected node. LAN is preferred; an outbound authenticated relay through the main PC's existing Cloudflare Tunnel is the fallback.

Example requests:
- "Run this ComfyUI workflow on gpu-node."
- "Read the project files on work-laptop."
- "Compare GPU availability across all nodes."
- "Run tests on main-node."

Every result must identify the actual target node. The system must never silently run a request on the main PC when the requested worker is offline.

---

## 5. Unified Nodes dashboard

Add a **Nodes** tab to the existing Tkinter tray dashboard. Do not introduce a separate fleet-management application for v1.

### Fleet overview

| Node | Role | Status | Connection |
|---|---|---|---|
| DESKTOP-G0A9G70 | Main | Online | Local |
| DESKTOP-B17NF50 | GPU workstation | Online | LAN |
| DESKTOP-RU4STFC | Development laptop | Offline / Reconnecting | Relay |

### Add Computer

The primary action is **Add Computer**. It creates the short-lived invitation and provides the signed installer download. The dashboard must make the process understandable without exposing ports, certificates, or network configuration.

### Pending approval card

Show the device identity fingerprint and a human-verifiable one-time phrase/code alongside hostname and hardware details. Make it clear that discovery is not approval.

### Node detail view

Clicking a node shows:
- immutable node ID, nickname and hostname;
- OS, agent version and update status;
- CPU, memory, GPU, VRAM and capability inventory;
- running processes (within granted visibility);
- approved local workspaces and permission grants;
- connection type, latency, last heartbeat and connection history;
- current jobs and recent job outcomes;
- authentication events, logs and last disconnect reason;
- write-lock and per-node policy state.

### Actions

- Approve / reject pending node.
- Rename node and change role label.
- Change permission profile and workspace grants.
- View hardware and run a safe health check.
- Disconnect, revoke, or re-pair.
- Trigger a signed update / rollback.
- View diagnostics and copy a support bundle that excludes secrets.

A node is **Online** only after an authenticated mTLS session is established. A discovery beacon alone must never make it online.

---

## 6. Networking that users never configure

Discovery and transport are automatic implementation details.

### Preferred path: LAN

- Main PC advertises a minimal service using mDNS/DNS-SD, with a narrowly scoped UDP fallback if required by Windows network behavior.
- Agent discovers the intended main node and verifies its cryptographic identity.
- Agent opens an outbound TLS 1.3 connection to the main PC.
- No inbound listening port is required on the worker.
- Firewall rules, if required, are created narrowly by the installer/coordinator and explained in plain language.

Suggested discovery service: `_robist-builder._tcp.local`.

Discovery metadata may include protocol version, coordinator ID, nickname, LAN port and a short-lived nonce. It must not include secrets, workspace paths, tokens, or private keys.

### Fallback path: authenticated relay

If LAN discovery or direct connection fails:
- the agent connects outbound to the dedicated fleet relay route behind the existing main-node Cloudflare Tunnel;
- the relay carries authenticated agent traffic to the coordinator;
- the worker does not need a public IP, inbound firewall rule, tunnel token, or its own tunnel;
- the same mTLS identity and authorization policy applies as on LAN.

The agent periodically checks whether LAN has become available again and switches back without user intervention.

### Discovery is not trust

mDNS, UDP broadcast, hostname, IP address and network presence are only discovery hints. They never authorize enrollment, provisioning, or job execution.

---

## 7. Mandatory security architecture: mutual identity and anti-impersonation

**Security objective:** an unauthorized machine must not impersonate the main coordinator, and an unapproved or cloned machine must not impersonate a trusted worker.

All trust decisions are based on cryptographic signatures and proof of private-key possession. Hostnames, IP addresses, node IDs, pairing codes and device metadata are never authentication credentials.

### 7.1 Separate the identities and keys

Use distinct key pairs for distinct purposes:

| Key / certificate | Purpose | Private-key location |
|---|---|---|
| Robist trust root | Trust anchor embedded in official installer | Offline / protected Robist signing environment |
| Coordinator identity key | Proves the main PC is the intended coordinator; signs approvals and provisioning envelopes | Main PC, protected key store |
| Coordinator identity certificate | Binds coordinator identity and public key to the Robist trust chain | Public; presented by main PC |
| Main Node CA signing key | Issues and revokes worker X.509 certificates | Main PC, preferably TPM/CNG |
| Main Node CA certificate | Authorizes the main PC's Node CA under the pinned Robist trust root | Public; distributed in the verified trust chain |
| Worker device key | Proves the worker's device identity during mTLS | That worker PC only |
| Worker client certificate | Binds worker node ID to its public key; issued by the main Node CA | Public; presented by worker |

**Do not reuse the coordinator identity key as the Node CA signing key.** The coordinator identity key authenticates the main PC and signs approval/provisioning messages. The Node CA key signs worker certificates. Both are independently protected and rotated.

For a standard PKI chain, the Robist trust root signs the main coordinator identity certificate and the main PC's constrained Node CA certificate. The Node CA certificate is scoped to that coordinator/fleet and has appropriate CA constraints. The main Node CA then issues worker client certificates. The official installer embeds only the Robist root public trust anchor, never its private key.

If a deployment cannot obtain a Robist-root-signed coordinator/Node-CA identity, it must use an explicit, authenticated first-time trust ceremony and pin the verified coordinator identity. It must not silently trust whichever certificate is returned by the first LAN response.

### 7.2 Prevent a fake main coordinator

The official installer contains the Robist trust-root public key and verifies the signed bootstrap invitation.

Before accepting provisioning instructions, a worker MUST:
1. Validate the coordinator identity certificate chain to the pinned Robist trust root.
2. Validate the coordinator identity, certificate validity, intended usage and coordinator ID against the invitation.
3. Validate the Node CA certificate chain and confirm it is authorized for that exact coordinator/fleet.
4. Verify coordinator signatures on approval and provisioning envelopes.
5. Reject unknown, expired, mismatched, revoked or incorrectly signed coordinator identities.
6. Reject silent replacement of a coordinator key or CA key.

The coordinator identity certificate binds the coordinator public key to its identity. Every approval/provisioning response is signed by the coordinator identity private key. The private key never leaves the main PC.

Coordinator key changes require a trusted rotation: an authenticated transition signed by the currently trusted key and validated against the pinned trust chain, or a recovery/re-enrollment process rooted in the Robist trust root. A new key returned by an untrusted network endpoint is never accepted automatically.

### 7.3 Prevent a fake worker

Each worker generates its own unique key pair locally before requesting approval.

After explicit approval:
1. The main node records the exact worker public key and its fingerprint against the pending node ID.
2. The main Node CA issues a standard X.509 client certificate containing the worker identity and public key, with client-auth usage and appropriate constraints.
3. The worker stores its private key locally and receives only its signed certificate and public trust chain.
4. On every connection, TLS 1.3 mTLS verifies the certificate chain and proves possession of the matching worker private key.

The gateway MUST validate:
- trusted Node CA chain and certificate signature;
- validity period and intended client-auth usage;
- node ID / public-key binding;
- authoritative registry state and revocation status;
- assigned permissions from the coordinator's registry;
- concurrent-session policy.

The gateway never trusts a worker's self-reported node ID, hostname, role, capabilities or permissions without matching them to the authoritative registry. A worker cannot self-assign roles or permissions.

A copied certificate, hostname, node ID or public key is insufficient to authenticate without the corresponding private key.

### 7.4 Registration and relay service is not an authority

Any public registration, discovery or relay service is a transport/helper service only. It may:
- relay a registration request;
- relay a signed approval/provisioning response;
- help a worker locate the coordinator;
- forward an authenticated agent connection.

It MUST NOT independently:
- approve a worker;
- issue a valid worker certificate;
- modify worker permissions;
- replace the coordinator identity;
- reauthorize a revoked node;
- create or recover the main Node CA private key.

A compromised relay/registration service must not be able to take over the fleet. Authorization remains with the main coordinator and its protected signing authority.

### 7.5 Private-key protection

Preferred Windows key protection order:
1. TPM-backed, non-exportable keys through Windows CNG when available.
2. OS-protected CNG key storage.
3. DPAPI-protected software key fallback.

Private keys are generated and retained on their own machine. Never transmit them, put them in the installer, store them in SQLite, or write them to ordinary logs/configuration.

DPAPI protects keys at rest; it does not protect a key from malware or an attacker who already controls the Windows account/process allowed to use it. TPM-backed storage reduces extraction/cloning risk but cannot prevent an attacker controlling an authorized machine from asking it to use its key.

### 7.6 Certificates, sessions and revocation

- Require TLS 1.3 with mutual certificate authentication for worker control channels.
- Use unique certificates per installation and short-lived worker certificates with authenticated renewal.
- Check revocation against the coordinator's authoritative registry on every new connection and enforce revocation on active sessions.
- Default to one active session per node; any multi-session exception must be explicit and audited.
- Reject expired certificates, revoked identities, stale approvals, replayed challenges and mismatched node/public-key bindings.
- Use fresh nonces, request IDs, timestamps, expiry windows and idempotency keys for enrollment and job messages.
- Record suspicious duplicate identity/session use and authentication failures.
- Revoking a node immediately blocks new jobs and terminates its active session.

A six-digit code or human-readable phrase is only a comparison/verification aid. It is never a credential and never substitutes for a device key, signed invitation, coordinator signature or mTLS.

### 7.7 Security acceptance tests -- mandatory

Before enabling remote execution, demonstrate all of the following:

1. A fake coordinator cannot provision a worker.
2. A LAN machine cannot impersonate the coordinator.
3. An unapproved worker cannot connect to the gateway.
4. A worker cannot authenticate with another node's certificate without its private key.
5. A worker cannot change its node ID, role or permissions to gain access.
6. A revoked worker cannot reconnect with previously issued credentials.
7. A compromised registration/relay service cannot independently authorize a device.
8. A worker rejects provisioning signed by an untrusted coordinator.
9. Replayed, expired or already-used enrollment invitations/approvals are rejected.
10. Unknown coordinator key rotation is not silently trusted.
11. Duplicate active sessions follow the configured policy and are audited.
12. The private coordinator and Node CA keys never appear in installer contents, network payloads, SQLite, logs or worker storage.

**Threat boundary:** no design can guarantee protection after full compromise of the main PC and its signing authority. A compromised coordinator requires incident response, CA/key rotation, revocation and worker re-enrollment. A compromised worker must be containable through least privilege and immediate revocation.

---

## 8. Authorization: pairing is not blanket permission

A device being approved means it has a cryptographic identity and may connect. It does not automatically receive unrestricted access to every workspace or command.

- New nodes start with health/metadata visibility only.
- Grant capabilities per node and operation: health, file read, file write, tests, command execution, GPU jobs.
- Workspace access remains scoped by existing workspace approval IDs, TTL, session binding, read/write flags and revocation.
- Every job specifies the target node ID, requesting MCP session, action, workspace grant, deadline and audit correlation ID.
- The main coordinator enforces policy before dispatch; the agent independently enforces local policy before execution.
- Keep arbitrary shell execution disabled unless explicitly granted.
- Preserve output limits, execution timeouts, cancellation, concurrency limits, write locks and audit logging.
- A worker cannot approve itself, issue certificates, change coordinator policy or enroll another device.

The existing Remote Builder workspace approval system remains a separate mandatory gate. Fleet routing must not bypass it.

---

## 9. Worker lifecycle and automatic recovery

The user should not operate this state machine. It exists to make the service reliable and to give the dashboard accurate status.

| Internal state | Dashboard wording | Agent behavior |
|---|---|---|
| `UNREGISTERED` | Setting up | Generate identity and discover coordinator |
| `DISCOVERED` | Found main PC | Verify coordinator identity |
| `PENDING_APPROVAL` | Waiting for approval | Stay connected/retry status; execute nothing |
| `PAIRING` | Securing connection | Verify signed provisioning and install certificate |
| `ONLINE_LAN` | Online Â· LAN | Heartbeat and accept authorized jobs |
| `ONLINE_RELAY` | Online Â· Relay | Same policy over authenticated relay |
| `DEGRADED` | Needs attention | Report diagnostics; restrict risky operations |
| `OFFLINE` | Reconnecting | Retry discovery and relay with backoff |
| `REVOKED` | Access revoked | Stop jobs, invalidate credentials and require fresh pairing |
| `UPDATING` | Updating | Drain jobs, verify/install update, health-check and rollback |

### Recovery behavior

- Windows Service Control Manager starts the agent at boot and restarts it after a crash using bounded restart policy.
- Reconnect with exponential backoff and jitter, capped around 60 seconds.
- Re-discover after DHCP changes, Wi-Fi roam, VPN changes, sleep/resume, network transition or main-node restart.
- Prefer LAN; fall back to relay; periodically re-check LAN.
- Heartbeat every 15-30 seconds; mark stale only after a configurable missed-heartbeat threshold.
- Use idempotent job IDs and deduplication; never replay expired or no-longer-authorized jobs.
- When main node is offline, fail closed: no new jobs and no implicit offline authorization.
- Queue only bounded telemetry while disconnected, never arbitrary commands.
- Renew certificates over an authenticated session before expiry. Never fall back to unauthenticated mode.
- Repeated crashes or failed updates move the agent to **Needs attention** and expose diagnostics.

---

## 10. Updates and software lifecycle

**Implementation status:** The signed update pipeline is implemented in code. The coordinator publishes Ed25519-signed manifests for explicit target-node lists; the worker verifies the coordinator signature, target identity, HTTPS-only download, signed package size and SHA-256 before staging. Updates are offered only while a worker is idle, so new jobs are drained until the update is applied or rejected. The Windows updater uses a same-volume staged executable and backup, restarts the service, waits for a fresh authenticated-heartbeat health marker, and restores the previous executable/version if health confirmation fails. Workers report failed releases so the coordinator suppresses repeat offers to that node. Workers from pre-update builds need a one-time reinstall with the latest `RobistNodeSetup.exe` to bootstrap version reporting and install the updater helper. Live service replacement and rollback still require physical worker acceptance; production Authenticode signing remains a release gate.

The main dashboard is the single place to view fleet agent versions and rollout health.

- Robist publishes signed, versioned installer and update artifacts.
- The agent verifies the signed manifest and package hash before installation.
- The coordinator may stage or roll out an approved signed release to nodes.
- Updates drain active jobs, install atomically, restart the service and run a health check.
- On failure, roll back to the last verified version and report the failure.
- No update may replace trust roots, coordinator identities or CA keys without the separate authenticated key-rotation procedure.
- Main PC updates continue to use the existing repository/startup workflow; this proposal does not require a new main-node service installer.

Uninstall now stops/removes the Windows service, deletes the Program Files application directory, and removes the LocalAppData and ProgramData Robist NodeAgent state directories (including the DPAPI-protected device key and worker certificates). This is application-level credential-file cleanup, not a guarantee of forensic media erasure, and it does not itself revoke the coordinator-side node. The operator must revoke from the main PC first; coordinator audit history remains intact. A previously revoked installation is reset to a fresh key and new node ID when the operator starts setup with a new invitation; approval is required again.

---

## 11. MCP tool experience

Keep the existing public MCP endpoint and OAuth 2.1/PKCE client connection unchanged. Add fleet operations behind the existing gateway.

Candidate tools (exact schemas to be finalized during implementation):

| Tool | Purpose | Default access |
|---|---|---|
| `list_nodes` | List fleet nodes and status | Read-only |
| `get_node_info` | Hardware, capabilities, identity and health | Read-only |
| `node_health_check` | Bounded health probe using fresh worker-signed telemetry | Read-only |
| `get_fleet_telemetry` | Read the latest validated CPU, RAM, disk, GPU and process snapshot for one node or the fleet | Read-only |
| `request_node_pairing` | Create/view an invitation | Admin-gated |
| `revoke_fleet_node` | Permanently revoke a secondary worker, invalidate its grants, cancel coordinator-tracked jobs, release GPU reservations and send a signed drain command on its next authenticated heartbeat; requires `confirmation="REVOKE"` | Admin-gated |
| `uninstall_fleet_node` | Revoke a secondary worker and re-offer a coordinator-signed remote-uninstall command on authenticated heartbeats; requires `confirmation="UNINSTALL"` | Admin-gated |
| `publish_fleet_agent_update` | Publish a coordinator-signed update manifest for an explicit staged set of worker nodes | Admin-gated |
| `revoke_fleet_agent_update` | Revoke a published update release; requires `confirmation="REVOKE"` | Admin-gated |
| `rename_node` | Change display nickname | Admin-gated |
| `node_make_tree`, `node_search_files`, `node_read_file` | Remote file inspection | Workspace approval |
| `node_write_file`, `node_apply_diff` | Remote file mutation | Write approval |
| `node_run_command`, `node_run_pytest` | Remote execution/testing | Explicit execution grant |

Every operation that acts on a node requires an explicit `node_id` or an unambiguous nickname resolution. Results include node ID, nickname, hostname, connection path and audit ID. Never silently choose another machine.

The main node validates the requester's MCP session, node policy, workspace grant, write lock and operation scope before dispatch. The worker verifies the signed job envelope, target node, expiry, policy and local workspace scope before executing.

---

## 12. Data model and service boundaries

Use the existing SQLite database initially, with versioned migrations and transactional updates. Private keys never belong in SQLite.

Suggested tables:
- `fleet_nodes`: immutable node ID, nickname, hostname, platform, public-key fingerprint, certificate metadata, status, capabilities, timestamps.
- `fleet_pairing_challenges`: invitation/challenge ID, coordinator ID, expiry, single-use state, pending public key, attempt count.
- `fleet_node_connections`: connection ID, node ID, LAN/relay path, peer address, connected time, last heartbeat, agent version.
- `fleet_node_policies`: node ID, policy version, allowed capabilities, limits, read-only/write-lock flags.
- `fleet_jobs`: job ID, target node, requester/session, workspace approval ID, action, payload hash, status, deadline, result summary, audit ID.
- `fleet_certificates`: serial, node ID, issuer, issue/expiry/revocation timestamps and status; no private keys.
- `fleet_events`: append-only lifecycle/security events correlated with existing audit records.

Enforce unique normalized nicknames and public-key fingerprints, foreign keys, indexes on status/last-seen, bounded telemetry retention, and migration backup/rollback. The main coordinator's registry is authoritative for node identity, role, policy and revocation.

### Service boundaries

**Main coordinator**
- Fleet registry, invitation creation, approval, policy and audit.
- Coordinator identity signing and local Node CA certificate issuance.
- LAN discovery advertisement and authenticated relay endpoint.
- Agent connection manager and job router.
- Dashboard and update coordinator.

**Secondary agent**
- Local device identity and protected private key.
- Discovery and authenticated outbound connection.
- Hardware/health reporting.
- Local workspace and execution policy enforcement.
- Bounded job execution and result delivery.
- Signed update/recovery lifecycle.

**Registration/relay infrastructure**
- Discovery assistance and message/connection relay only.
- No authorization database that can override the main coordinator.
- No ability to issue certificates, approve nodes or rotate trusted identities.

---

## 13. Failure scenarios and user-visible behavior

| Situation | What the user sees | System behavior |
|---|---|---|
| New node is found | Waiting for approval | Pending only; no jobs |
| LAN discovery is blocked | Finding main PC / Connecting | Retry and use relay automatically |
| Main PC changes IP | Reconnecting briefly | Re-discover and validate same identity |
| Wi-Fi disconnect / laptop sleeps | Offline Â· Reconnecting | Background retry |
| Main MCP restarts | Reconnecting briefly | Agent reconnects; registry/policy reload |
| LAN path fails | Online Â· Relay | Switch to authenticated relay |
| LAN becomes available | Online Â· LAN | Switch back automatically |
| Main PC is offline | Main offline | No new jobs; worker fails closed |
| Agent crashes | Reconnecting / Needs attention | Windows service restart and diagnostics |
| Certificate expires | Securing connection / Needs attention | Authenticated renewal or admin recovery |
| Node is revoked | Access revoked | Active session closed; reconnect rejected |
| Update fails | Update failed Â· Rolled back | Restore last verified version |
| Coordinator identity changes unexpectedly | Trust verification failed | Reject connection; require trusted recovery |
| Duplicate hostname | Separate pending device | Unique node IDs; admin assigns distinct names |
| Same identity connects twice | Security warning / Session conflict | Enforce one-session policy and audit |

The normal path must be automatic. Troubleshooting UI is for exceptional failures, not a required part of installation.

---

## 14. Implementation roadmap

The roadmap follows the user journey. Do not build backend infrastructure that does not serve a defined user-visible step.

### Phase 0 -- UX and security contract
- Sign off on the golden path in Sections 1-2.
- Define coordinator identity bootstrap and Robist trust-root operations.
- Define separate coordinator identity and Node CA key lifecycle.
- Select Windows service packaging, LAN discovery, relay transport and update technology.
- Freeze the enrollment protocol and security acceptance tests.

### Phase 1 -- Main-node foundation (implemented)
- Add the SQLite fleet registry and persistent local main-node identity.
- Inventory the main PC as the local worker, including best-effort hardware and capabilities.
- Expose `list_nodes`, `get_node_info`, and `node_health_check` MCP tools.
- Add the Nodes tab to the existing tray dashboard.
- Preserve the existing `start.bat`, MCP endpoint, OAuth, workspace grants and write lock.

### Phase 2 -- Main-controlled identity, enrollment and worker agent (implemented in code; signing/physical acceptance pending)
**Implemented in this increment**
- Protect separate coordinator identity and Node CA Ed25519 private keys with Windows DPAPI; persist public certificates only.
- Use an explicit first-time SHA-256 fingerprint-pinning ceremony because the offline Robist trust-root signing infrastructure is not yet available. Do not describe the self-signed coordinator certificate as Robist-root-signed.
- Create 10-minute, single-use, enrollment-only invitations with a random bearer token, signed bootstrap payload and challenge nonce.
- Require worker Ed25519 proof-of-possession before creating a pending registry entry.
- Add main-dashboard **Add Computer**, **Approve Selected**, and **Reject / Revoke** actions.
- Add `POST /fleet/enroll` and `POST /fleet/provision` endpoints; neither endpoint permits job execution.
- Issue a 90-day worker client certificate from the separate Node CA only after explicit main-dashboard approval.
- Add the Windows enrollment bootstrap at `node_agent/enroll.py`; it protects the worker private key with DPAPI, verifies the pinned coordinator identity and signed provisioning, and stores the issued certificate.

**Implemented in code**
- Package `RobistNodeAgent.exe` and `RobistNodeSetup.exe` with PyInstaller.
- Install and supervise the Node Agent as a Windows service with automatic start, bounded SCM recovery and clean uninstall.
- Preserve the main-PC-only lifecycle management model; secondary PCs install/run only the agent.

**Still required to finish Phase 2**
- Production Authenticode signing requires an externally provisioned organization-issued code-signing certificate and private key.
- Improve invitation listing/revocation and enrollment diagnostics.
- Complete the separate Node CA dual-trust rollover and dashboard-guided recovery for damaged DPAPI keys or corrupted identity state. Coordinated worker device-key rotation is implemented independently of certificate renewal. The enrollment client fails closed and preserves unreadable/malformed key material and the existing node ID; it does not automatically repair the identity.
- Complete physical installation/service acceptance on the GPU PC and work laptop.
- Complete independent security review and acceptance tests before production rollout.

### Phase 3 -- Automatic connectivity and recovery (implemented in code; physical acceptance pending)
- Advertise the main coordinator on LAN with mDNS/DNS-SD; discovery is a hint only.
- Establish an outbound worker session authenticated by the issued client certificate and proof of private-key possession.
- Use TLS 1.3 mutual authentication on direct LAN connections.
- For Cloudflare HTTPS relay, use TLS to the edge plus end-to-end signed challenge/heartbeat messages; do not misrepresent edge-terminated TLS as end-to-end mTLS.
- Implement heartbeat, sleep/resume, reconnect, duplicate-session handling, revocation enforcement and service recovery.

### Phase 4 -- Unified fleet execution

**Phase 4A â€” Remote hardware inventory and health telemetry (implemented in code; physical worker acceptance pending)**
- Collect bounded CPU model/core count/utilization, RAM capacity/usage, up to eight disk volumes, NVIDIA GPU model/VRAM/utilization/temperature, process count and top ten process resource summaries. Do not collect command lines, file contents or environment secrets.
- Include the telemetry snapshot in both LAN and HTTPS-relay heartbeat envelopes; the worker Ed25519 signature covers the telemetry payload as well as the heartbeat nonce and timestamp.
- Validate schema, timestamp, numeric bounds, collection counts and an 8 KiB payload ceiling on the main coordinator before persistence.
- Store the latest validated snapshot and timestamp in the authoritative fleet registry; expose `get_fleet_telemetry` and telemetry-backed `node_health_check` through the main MCP.
- Display CPU, RAM, GPU and telemetry freshness in the main Nodes dashboard.
- Keep this phase read-only: no shell execution, file access, process control or GPU workload submission.

**Phase 4B â€” Remote file operations (implemented in code; physical acceptance pending)**
- Implemented worker-side confined primitives for tree, search, read, write, edit and read-only diff in `node_agent/file_ops.py`.
- Enforce relative paths beneath an explicit granted root, reject parent traversal and symlink components, cap file sizes and result counts, and use atomic replacement for writes.
- Added focused worker sandbox tests for read/write/edit/tree/search/diff, traversal, oversized files and symlink rejection.
- Implemented coordinator-owned per-node remote workspace grants tied to a live main-side MCP workspace approval/session; write grants require an existing write-enabled approval and the global write lock is checked again at dispatch.
- Implemented coordinator-signed, short-lived, node-bound task envelopes over the existing LAN mTLS or signed HTTPS relay heartbeat response. Workers validate the coordinator signature, node ID, grant ID, operation, expiry and bounded arguments before calling the confined primitives.
- Worker results are signed with the enrolled device key and returned through the next authenticated heartbeat. The coordinator verifies the result signature and job/node binding before returning it to the MCP caller.
- Added MCP tools for remote tree/search/read/write/edit/diff with explicit node and grant targeting, bounded wait time, audit correlation and no implicit fallback to the main PC.
- Added automated tests for grant revocation, write-lock enforcement, task signature/tamper, replay/idempotency, worker result signatures, and TLS 1.3 dispatch/result flow.
- Physical LAN/relay worker acceptance, failure-injection, and independent security review remain release gates.

**Phase 4C â€” Controlled remote execution (read-only implemented; writeback pending)**
- Added coordinator-owned fleet_remote_execution_grants and fleet_remote_execution_jobs. A separate execution grant is bound to one approved worker, one live main-side workspace approval, one MCP session, an exact list of absolute .exe paths, a maximum runtime and a short grant lifetime.
- Added coordinator-signed, node-bound, short-lived execution-task envelopes over the existing authenticated LAN mTLS and signed HTTPS relay heartbeat paths. The worker verifies the coordinator signature, target node, expiry, exact executable allowlist, argument bounds and read-only workspace policy before launch.
- Added a per-job AppContainer runner. It verifies TokenIsAppContainer, an empty capability set and Low integrity before resuming the suspended process. The workspace is granted read/execute only; private temp/profile directories are separately writable. The child receives a minimal environment, no inherited handles except stdin/stdout/stderr, no network capabilities, and a Job Object with process-count, memory, CPU-time and kill-on-close limits.
- Stdout/stderr are captured through pipes with a combined 64 KiB ceiling. Timeout, cancellation and output overflow terminate the process job. The worker continues heartbeats while a job runs, returns device-signed results and caches completed job IDs to prevent replay.
- Added MCP tools: grant_remote_execution, remote_execute, get_remote_execution_job, cancel_remote_execution, list_remote_execution_grants and revoke_remote_execution. Every grant and job is audited and remains subordinate to the live workspace approval and coordinator policy.
- Shell/script-host executables are denied. The exact executable path must be allowlisted and must reside inside the approved workspace or a trusted Windows/Program Files directory; a workspace approval alone never authorizes execution.
- Writable remote execution is explicitly rejected. The current AppContainer is read-only against the approved workspace; staged workspace writeback, pytest workflows that need to modify project files and desktop/process control remain pending.
- Automated Windows tests verify AppContainer token/Low integrity, no network loopback, inability to read service-state files or change workspace ACLs, bounded output, cancellation, shell denial, signed task/result verification, replay handling, grant revocation and heartbeat dispatch.
- The Node Agent service itself remains LocalSystem. The child token is a Windows AppContainer derived from that service token, not a separately provisioned local user account; the child is checked for AppContainer state, zero capabilities and Low integrity before resume. Do not describe this as a separate non-admin logon account.
- Do not treat this as production acceptance yet: validate the actual installed service-origin token on a secondary PC, process-tree descendant termination, grant expiry/revocation during a live job, LAN/relay operation and independent Windows security review.

**Phase 4D â€” GPU workload orchestration (implemented in code; physical GPU-worker acceptance pending)**

**GPU selection and reservation**
- Implemented `src/remote_builder_mcp/gpu_scheduler.py` and MCP tools `select_gpu_node`, `reserve_gpu_node`, `release_gpu_reservation` and `list_gpu_reservations`. Selection uses online, trusted nodes and worker-signed telemetry no older than 60 seconds; the main node samples its own GPU telemetry on demand.
- Selection supports minimum free VRAM, GPU-name matching, exact node targeting, maximum GPU utilization and maximum temperature. Invalid, stale, malformed or unavailable telemetry is rejected.
- Coordinator-owned SQLite VRAM reservations are keyed by node/GPU index and MCP session. Reservation creation is serialized with `BEGIN IMMEDIATE`, subtracts active reservations from reported free VRAM, requires fresh capacity, expires automatically (30â€“3600 seconds), and can be released/listed only by its owning session. Reservation/release events are audited.

**Approved ComfyUI workflow lifecycle**
- Added coordinator-owned workflow templates and jobs in `src/remote_builder_mcp/fleet_comfyui.py`. Template registration requires a live workspace approval belonging to the calling MCP session; submission requires the same session, an online/trusted/non-revoked target worker, and a live GPU reservation and workspace approval that both remain valid for the requested workflow timeout plus a 30-second safety margin.
- Templates accept only the reviewed built-in ComfyUI API node allowlist: `CheckpointLoaderSimple`, `CLIPTextEncode`, `EmptyLatentImage`, `KSampler`, `VAEDecode` and `SaveImage`. Custom nodes, undeclared inputs, unknown parameters, oversized graphs, unsafe output prefixes and out-of-range parameter values are rejected. Only explicitly bound prompt/seed/steps/CFG/dimension/batch inputs can vary at submission.
- The coordinator signs node-bound, short-lived task envelopes. Worker progress and results are signed by the enrolled worker key and verified against the registered node identity. Both HTTPS relay and LAN TLS heartbeat transports carry the same task, progress, cancellation and result fields.
- The worker submits only to its own local ComfyUI API at `127.0.0.1:8188`; the coordinator cannot supply an arbitrary API endpoint. The worker bypasses environment proxies for this loopback request, validates the coordinator signature, target node, envelope validity, graph size, node allowlist and exact node input schema before submission. Cancellation targets the worker's specific ComfyUI prompt rather than interrupting unrelated local generation.
- Supports queued, dispatched, running, cancel-requested, completed, failed, cancelled, timeout and expired states. Queued cancellation, template revocation, job expiry and terminal results release the associated GPU reservation. A worker restart does not blindly replay a possibly submitted prompt: an orphaned dispatched job is failed and its reservation released.
- Output retrieval is limited to four PNG/JPEG/WebP images and 1.5 MB total per job. The worker validates output names/subfolders and image signatures; the coordinator independently verifies MIME/magic, byte count, SHA-256, filename and total size before storing the signed result.
- Added MCP tools: `register_comfyui_workflow_template`, `list_comfyui_workflow_templates`, `revoke_comfyui_workflow_template`, `submit_comfyui_workflow`, `get_comfyui_job` and `cancel_comfyui_job`. Registration, submission, cancellation and revocation are audited; template/job data is session-scoped.
- Automated tests cover unsafe/custom node rejection, declared parameter enforcement, reservation ownership, signed dispatch/progress/result, heartbeat dispatch and cancellation, worker-side signature verification, bounded artifact retrieval and reservation release on completion/expiry.
- Remaining release gates: physical GPU-worker acceptance over LAN and HTTPS relay, real ComfyUI model/workflow smoke tests, failure-injection on service restart/cancellation, and independent security review. ComfyUI is not enabled as a general-purpose arbitrary-node execution surface.

- Enforce workspace approvals, per-node trust, reservation ownership, job expiry, cancellation and audit for every GPU workload.

### Phase 5 -- Updates, removal and operational polish (partial)

**Implemented â€” worker revocation and signed remote drain**
- Added the MCP action `revoke_fleet_node`; destructive revocation requires the exact confirmation string `REVOKE`. The main coordinator is never revocable.
- Revocation invalidates the worker certificate and grants, cancels coordinator-tracked file/execution/ComfyUI jobs, releases the worker's GPU reservations and records an audit event.
- A revoked worker can make a final proof-of-possession heartbeat using its registered certificate. The coordinator verifies the worker signature and nonce, then returns a coordinator-signed `status=revoked` acknowledgement with a node-bound, nonce-bound drain command. That special response does not accept telemetry/results, mark the worker online or dispatch tasks.
- The worker verifies the coordinator signature and command binding, requests cancellation of its active AppContainer execution and ComfyUI prompt, persists `status=revoked` in its protected local enrollment state, and exits its agent service loop. Subsequent Windows service restarts read that local state and refuse to reconnect, preventing a recovery-policy restart loop.
- If the worker is offline when revoked, it receives the drain command only when it reconnects. A worker that cannot reach the coordinator cannot receive a remote command; its already-running local work remains bounded by its local timeout/cancellation behavior.
- Automated tests cover the signed drain acknowledgement, nonce replay rejection, worker-side active-runner cancellation, invalid command rejection, revocation cascade and main-node protection.

**Implemented â€” signed staged agent update and rollback pipeline**
- Added `publish_fleet_agent_update` and `revoke_fleet_agent_update` MCP tools. Publishing requires a semantic version, HTTPS package URL, SHA-256, byte size and explicit target worker IDs. Release manifests are signed with the coordinator Ed25519 identity key; versions must increase monotonically. Revocation requires `confirmation="REVOKE"`.
- Workers report their version in the signed heartbeat. The coordinator offers a release only to its target nodes and only when the worker is idle; while an update is offered, no new file/execution/ComfyUI task is dispatched to that worker.
- The worker verifies the manifest signature, protocol, target node, version, HTTPS URL, package size and SHA-256. HTTPS redirects cannot downgrade to HTTP. The update ZIP must contain exactly `RobistNodeAgent.exe`; its extracted size and Windows PE header are checked before staging.
- The worker launches the installed `apply_update.ps1` helper. It stages the new executable on the install volume, backs up the current executable/version, stops and replaces the service binary, restarts the service and waits for a fresh authenticated-heartbeat health marker. If health confirmation fails, it restores the previous executable/version and restarts the previous service. The worker reports a failed release on its next signed heartbeat; the coordinator suppresses repeat offers for that node rather than blocking its jobs indefinitely.
- `scripts/build-fleet-agent.ps1 -Version 1.2.3` builds the service and installer, bundles the updater helper into the installer, and emits `dist/RobistNodeAgent-1.2.3-update.zip` plus its SHA-256 and size in `dist/build-info.json`. The ZIP contains only the agent executable. Host the ZIP over HTTPS and publish its metadata through the MCP tool.
- Automated tests cover manifest signing/verification, target restrictions, monotonic versioning, failed-release suppression, package hash/size validation, archive contents, staging and updater launch. The PowerShell updater parses successfully, and the Windows development build completed.

**Implemented â€” revoked-identity re-pair and local uninstall cleanup**
- After the agent verifies a coordinator-signed drain command, it persists `status=revoked` locally. On the next installer run, `_prepare_fresh_pairing` detects that state in either LocalAppData or ProgramData and retires both old agent-state directories before enrollment proceeds.
- Fresh enrollment generates a new device key and node ID, uses a new one-time invitation, and remains pending until the main PC approves it. The old coordinator node remains revoked; its audit history is retained.
- Local uninstall stops/removes the Windows service, removes the Program Files application directory, and deletes both LocalAppData and ProgramData `Robist/NodeAgent` state directories, including DPAPI-protected key blobs and worker certificates. This is application-level file cleanup, not forensic media sanitization, and it does not itself revoke the coordinator node; revoke centrally first.
- Automated lifecycle tests cover revoked-state cleanup, preservation of approved identities and removal of application state.

**Implemented â€” coordinator-authorized remote uninstall**
- Added the MCP tool `uninstall_fleet_node(node_id, confirmation)`. It requires exact `confirmation="UNINSTALL"`, rejects the main node through the existing worker-only revocation path, revokes the worker certificate/grants/jobs/GPU reservations first, and creates a durable per-node remote-uninstall request that is re-offered on authenticated heartbeats until the worker exits.
- A revoked worker's next authenticated heartbeat receives a coordinator-signed `remote_uninstall` control command bound to its node ID and that heartbeat's nonce. LAN and HTTPS relay share the same heartbeat response contract. The coordinator records each command send in fleet events and re-offers the same request with a fresh heartbeat-nonce binding on subsequent heartbeats, so a lost response can be retried. An offline worker stays revoked and the request remains pending until it reconnects.
- The worker verifies the coordinator signature before accepting the command, requests cancellation of active execution and ComfyUI jobs, persists the revoked state, copies the cleanup helper into a dedicated ProgramData staging directory with SYSTEM/Administrators-only ACLs, launches it as a separate process and exits its service loop.
- The packaged `remote_uninstall.ps1` disables SCM recovery, stops/deletes the service, waits for the agent process to exit, then removes the Program Files app, ProgramData identity files and per-user LocalAppData state. It leaves coordinator audit history intact. This is application-file cleanup, not forensic media sanitization.
- The helper is bundled in `RobistNodeSetup.exe` and installed alongside the agent. The worker executable itself is not asked to delete its own locked binary.
- Automated tests cover coordinator authorization/queueing, signature and nonce-bound delivery, revocation-first behavior, worker command validation, active-runner cancellation, helper staging and invalid-target rejection.

**Implemented â€” proactive worker certificate renewal and expired-certificate recovery**
- The coordinator starts renewal when the current worker certificate has 30 days or less remaining and the worker has no active execution/ComfyUI job or unacknowledged result. It stages a new 90-day client certificate for the same approved Ed25519 device public key and node URI; no new invitation, node ID or execution grant is created.
- The replacement is stored as a pending credential. The current certificate remains registered until the worker presents the replacement in a subsequent proof-of-possession heartbeat. The coordinator then promotes the pending certificate and clears the pending fields. If a heartbeat response is lost, the same pending certificate is re-offered, so the old credential remains usable until the replacement is proven.
- The coordinator signs the renewal envelope inside the heartbeat acknowledgement. The worker verifies the signed response, Node CA signature, node URI, client-auth EKU, exact device-key binding, serial and validity window, then atomically replaces its local certificate and reconnects with the new credential.
- If the current certificate has expired, the exact still-registered certificate plus a fresh device-key signature can recover through the authenticated HTTPS relay. That recovery acknowledgement contains only the replacement certificate: it does not accept telemetry/results, mark the worker online or dispatch work. Expired credentials cannot use the LAN mTLS path; the agent falls back to relay.
- Revoked workers are never renewed and continue to receive only their signed drain/uninstall control response.
- Automated tests cover proactive renewal, lost-response retry, promotion only after the replacement certificate is presented, expired-certificate relay recovery, LAN recovery rejection and device-key mismatch rejection.

**Implemented â€” dashboard worker-certificate lifecycle visibility**
- Added a coordinator-side, non-secret credential-status query that exposes only certificate lifecycle metadata: missing, valid, expiring, expired or revoked; remaining whole days; and whether a replacement certificate is staged.
- The Nodes dashboard now shows the selected worker's certificate status, remaining days and pending-renewal state alongside identity and telemetry details. It never displays certificate PEM, private key material or other credential secrets.
- Added regression coverage for valid, expiring, renewal-pending and revoked states. This is visibility/diagnostics only; it does not rotate device keys or the Node CA and does not recover damaged DPAPI identity material.

### Device-key rotation â€” implemented Phase 5 capability

Certificate renewal above is **not** device-key rotation: it reissues an X.509 certificate for the same registered Ed25519 public key. Coordinated device-key rotation is implemented separately in `fleet_security.py`, `fleet_transport.py`, `server.py` and `node_agent/agent.py`. The following describes the shipped state machine and its tested safety properties.

**Implemented protocol and state transitions**

1. **Coordinator request:** The main PC creates an auditable, expiring, single-use rotation request for one approved, non-revoked worker. Rotation starts only while the worker is idle. The request is bound to the node ID, rotation ID, current public-key fingerprint, coordinator identity and a fresh challenge.
2. **Worker stages a new identity:** The worker generates a new Ed25519 key pair locally. The new private key is protected with the same Windows DPAPI protection policy as the active key and written to a separate pending file using an atomic write. The active key, node ID and active certificate are not overwritten.
3. **Dual proof of possession:** The worker submits the new public key and two signatures over the same canonical, domain-separated rotation transcript: one from the currently registered key authorizing replacement, and one from the proposed key proving possession. The transcript binds node ID, rotation ID, coordinator challenge, both key fingerprints, timestamp and protocol version. A new-key-only request is never sufficient.
4. **Coordinator stages the replacement certificate:** The coordinator verifies the old signature against the currently registered key, verifies the new signature against the submitted public key, checks request expiry/replay/revocation/idle state, and records the pending public key. It issues a pending worker certificate for the new public key. The old public key and certificate remain authoritative and usable until promotion.
5. **Worker validates and stages certificate:** The worker accepts the pending certificate only inside a coordinator-signed response. It verifies the active trusted Node CA chain, certificate signature, exact node URI, client-auth EKU, serial, validity bounds and exact match to the staged private key. Certificate and pending-key files are atomically persisted; the active pair remains intact.
6. **New-key commit proof:** The worker opens a proof-only heartbeat using the pending certificate and new private key. The coordinator accepts this path only for the matching pending rotation and verifies possession against the pending public key. This commit heartbeat must not ingest telemetry/results or dispatch file, execution or ComfyUI work.
7. **Atomic coordinator promotion:** Only after valid new-key proof does the coordinator atomically promote the pending public key and certificate, clear pending rotation state and audit the promotion. The response is signed by the coordinator and bound to the rotation ID and heartbeat nonce. Retries must be idempotent if the response is lost.
8. **Worker promotion:** After verifying the signed promotion acknowledgement, the worker atomically promotes the pending private key/certificate to active state and removes pending/backup material safely. If the acknowledgement is lost, the worker retries with the pending pair and the coordinator returns the already-committed result; neither side may silently fall back to an unrelated key.

**Failure and safety rules**
- The old key remains authoritative until the coordinator has verified the new-key commit proof. A staged request or certificate alone never changes the registered identity.
- Revocation cancels pending rotation. Expired, replayed, mismatched, stale or cross-node rotation messages are rejected.
- If the old DPAPI-protected key cannot be opened, rotation must stop and preserve the original blob and node ID. Rotation is not a recovery bypass. Use the separately approved fresh-pairing/revocation workflow when the old key is irrecoverable.
- A crash or lost network response at every transition must be retry-safe. Never leave the coordinator and worker with no mutually accepted credential.
- Rotation must work over both LAN mTLS and HTTPS relay, but relay remains application-message authenticated; do not claim relay mTLS.
- No private key leaves the worker, enters SQLite, appears in logs, or is included in support bundles.

**Automated acceptance coverage**
- Valid old+new dual proof succeeds; old-key-only, new-key-only, wrong-node, wrong-rotation, wrong-challenge and tampered-transcript proofs fail.
- Pending certificate is bound to the new key and active credential remains unchanged before commit proof.
- Coordinator promotion is impossible before the new certificate/key is presented and verified.
- Lost response/retry before and after coordinator promotion is idempotent; worker can finish local promotion after restart.
- Replay, expiry, revoked worker, concurrent rotation, active-job rotation and certificate/key mismatch are rejected.
- DPAPI decrypt failure preserves the original key and identity files and does not create a replacement key.
- LAN and relay protocol paths exercise the same signed state machine.

### Separate remaining Phase 5 work

- **Node CA rotation:** a distinct dual-trust rollover protocol for coordinator transport certificates and worker certificates. Stage a new CA, distribute and acknowledge the new trust anchor through currently trusted coordinator-signed messages, issue replacement certificates, maintain old/new trust overlap during migration, and retire the old CA only after all active workers have migrated or been explicitly revoked. This must not be conflated with worker device-key rotation.
- **Damaged-identity recovery:** dashboard-guided, explicitly authorized recovery for DPAPI-unavailable or corrupted identity state. Preserve fail-closed behavior; never silently replace an existing key or reuse its node ID with a different key.
- **Dashboard diagnostics:** update progress/logs, actionable certificate/identity recovery status, and a secret-scrubbed support bundle.

**Implementation details and operator controls**
- Coordinator persistence: `fleet_device_key_rotations` tracks rotation ID, node ID, challenge, request/expiry, status, old/new fingerprints, certificate serial and commit time. `fleet_node_credentials` stores pending certificate metadata, pending public key and pending rotation ID. The pending private key is never transmitted to or stored by the coordinator.
- Worker persistence: a DPAPI-protected `device-key.pending.dpapi`, `worker-certificate.pending.pem` and atomic rotation-state marker keep the active key/certificate untouched until a signed commit acknowledgement is validated. Crash recovery resumes from the staged pair; damaged pending DPAPI material falls back to the active pair and sends an old-key abort.
- Operator MCP tools: `request_fleet_device_key_rotation` requires explicit `ROTATE` confirmation; `get_fleet_device_key_rotation_status` reports lifecycle state; `cancel_fleet_device_key_rotation` requires explicit `CANCEL` confirmation. Requests are only offered while the worker is idle, no certificate renewal is pending, and the active certificate has more than 30 days remaining. The proof/commit window is bounded to seven days; worker certificates are limited to 90 days.
- Rotation control heartbeats are proof-only. Proof, abort and commit control exchanges reject telemetry, results, active-job identifiers and version/update metadata. Promotion commits the new public key and certificate in one coordinator database transaction; the worker only promotes after verifying the coordinator-signed, nonce-bound acknowledgement.
- Revocation cancels active rotations. Even if a revoked worker submits a rotation message, the coordinator suppresses rotation handling and returns its signed drain/uninstall command. Cancellation/expiry metadata is retained until the worker reconnects with its old identity and the unused pending certificate can be retired safely.

**Verification and release boundary**
- Final full unittest discovery after device-key rotation and final hardening: **102 passed, 1 skipped** (symlink creation unavailable). Python compilation passed for the coordinator, LAN/relay transport, MCP server, worker agent and rotation tests. The suite includes coordinator/worker rotation lifecycle tests, TLS 1.3 LAN promotion, relay lifecycle, idempotent commit retry, DPAPI staged-key recovery, proof-only enforcement and signed drain during revocation.
- Earlier focused certificate-renewal tests: **6 passed**; focused remote-uninstall tests: **5 passed**.
- Python compilation passed for the modified coordinator, worker and certificate-renewal test modules.
- Windows PyInstaller build completed as version **1.2.6**. The setup archive contains `apply_update.ps1` and `remote_uninstall.ps1`; the update ZIP contains exactly `RobistNodeAgent.exe`. `dist/build-info.json` records SHA-256 and size. This is an unsigned development build.
- PowerShell updater and remote-uninstall helper syntax validation passed. PyInstaller produced the agent, setup installer and versioned update ZIP; the update ZIP contains exactly `RobistNodeAgent.exe`, its PE header and SHA-256/size metadata were verified. The setup executable archive was inspected and contains `remote_uninstall.ps1`. The current build is explicitly an **unsigned development build** because no organization Authenticode certificate is configured.
- The actual service stop/replace/restart/health-failure rollback, certificate renewal/recovery on an installed service, and uninstall/re-pair have not been exercised on a separately installed physical worker. Treat live update/rollback, fresh re-pair/uninstall, three-PC LAN/relay behavior, production Authenticode signing and independent security review as release gates.

**Still required**
- Node CA rotation as a separate dual-trust rollover, plus dashboard-guided recovery for damaged/unavailable DPAPI identity. Current enrollment fails closed, preserves the original key blob and node ID, and requires restoration of the original DPAPI context or coordinator revocation followed by approved fresh pairing; it must not silently replace the key.
- Physical acceptance of coordinator-authorized remote uninstall, including service recovery suppression, process shutdown, helper cleanup, offline delivery and post-uninstall verification. The code removes application files but does not provide forensic media sanitization.
- Dashboard update progress/logs, actionable identity/certificate diagnostics and a secret-scrubbed support bundle.
- Physical acceptance across main PC, GPU PC and work laptop.

### Remaining completion plan — prioritized work and exit criteria

The following is the outstanding delivery plan after the implemented Phase 5 device-key rotation. Do not reopen or reimplement completed coordinator/worker rotation, certificate renewal, signed drain, remote-uninstall command delivery, or dashboard certificate lifecycle visibility unless a regression is found. The remaining items are distinct work packages.

#### P0 — Complete before calling the fleet production-ready

1. **Node CA rollover (separate from worker device-key rotation)**
   - Design and implement a coordinator-signed, dual-trust migration for the Node CA.
   - Distribute the new trust anchor only over currently trusted coordinator-signed channels; require worker acknowledgement before issuing/accepting replacement certificates.
   - Support overlap of old and new CA chains, interrupted migration, restart/retry, offline workers, revoked workers and rollback.
   - Retire the old CA only after every non-revoked worker has migrated or has been explicitly revoked.
   - Never distribute the CA private key to workers; never accept an untrusted replacement root.
   - **Exit criteria:** automated tests cover old/new trust overlap, tampering, replay, partial rollout, lost acknowledgements, offline/reconnected workers, rollback and retirement gating; a physical multi-worker rehearsal completes without stranding a node.

2. **Physical multi-node acceptance (main PC + GPU PC + work laptop)**
   - Exercise real installation, approval, LAN mTLS, relay fallback, LAN-to-relay and relay-to-LAN transitions, DHCP/network changes, sleep/resume, firewall interruption and main-coordinator restart.
   - Verify GPU discovery/reservation, ComfyUI workflow dispatch, artifact transfer, cancellation, concurrent jobs and resource release on the actual GPU worker.
   - Verify remote file operations and exact-executable read-only AppContainer jobs against approved and denied workspaces; confirm writable remote execution and unrestricted shell remain unavailable.
   - Test offline revocation and delivery of signed drain/uninstall controls after reconnect.
   - **Exit criteria:** capture a repeatable test record for each physical machine and network path; no unauthorized job or file access; no leaked reservation; worker recovers without manual credential editing.

3. **Installed-service update, rollback, renewal and removal acceptance**
   - On a separately installed Windows worker, exercise signed update download, signature/hash validation, service stop/replace/restart, health check, failed-update rollback and recovery after power/network interruption.
   - Exercise proactive certificate renewal, expired-certificate relay recovery, coordinated device-key rotation, lost commit acknowledgement and restart recovery on the installed service (not only unit-test fixtures).
   - Exercise coordinator-authorized remote uninstall while online and offline, including service recovery suppression, helper ACLs, process shutdown, service deletion and app/state cleanup.
   - Verify the documented limitation: uninstall is application cleanup, not forensic media sanitization; command delivery is not proof of completed removal.
   - **Exit criteria:** signed test evidence from a physical worker; rollback restores a working prior version; no active credential is lost before its replacement is committed; cleanup leaves no running service or agent process.

4. **Production installer and update signing**
   - Obtain and protect the organization’s Authenticode code-signing certificate and define signing ownership, timestamping, renewal and revocation procedures.
   - Sign the installer, agent, updater, cleanup helper and release artifacts as appropriate; verify signatures before install/update/execute.
   - Complete per-invitation bootstrap/bundling so the normal onboarding flow does not depend on manually transferring an exported invitation JSON, while preserving short-lived single-use enrollment and coordinator fingerprint verification.
   - **Exit criteria:** clean-machine installation succeeds using the signed release artifact; invalid, modified, expired or untrusted signatures are rejected; build provenance and SHA-256 hashes are published with the release.

#### P1 — Complete before broad operator rollout

5. **Dashboard-guided damaged-identity recovery**
   - Add actionable states for DPAPI decryption failure, missing/corrupt active identity, pending-rotation recovery and certificate/CA trust mismatch.
   - Provide safe operator choices: restore the original Windows DPAPI context/backup, or revoke the old node and perform approved fresh pairing with a new identity.
   - Do not silently regenerate a key, reuse a node ID with a different key, bypass certificate validation or expose private-key material.
   - **Exit criteria:** dashboard explains the cause and safe next step; recovery is audited; tests prove original key blobs are preserved and unsafe identity replacement is rejected.

6. **Update and fleet diagnostics**
   - Add per-node update stages and timestamps (available, downloading, verifying, installing, health-checking, succeeded, rolled back, failed), with actionable sanitized error messages.
   - Add identity/certificate/CA lifecycle diagnostics and clear recovery actions without displaying PEM, private keys, DPAPI blobs, invitation secrets or bearer tokens.
   - Produce an operator-triggered support bundle containing version/build metadata, sanitized logs, service state, connection path, certificate fingerprints/status and relevant diagnostics.
   - Scrub secrets and personal/workspace content; bound bundle size and retention; require explicit operator action before export.
   - **Exit criteria:** tests inject representative failures and assert useful status plus secret redaction; support bundle inspection confirms no credentials or workspace file contents.

7. **Operational hardening and runbooks**
   - Document backup/restore for coordinator identity, Node CA, registry/database and audit history; define recovery objectives and key-custody responsibilities.
   - Document upgrade/rollback, CA rollover, worker re-pairing, revocation, offline-node handling and incident response.
   - Add retention/rotation policies for logs and audit records, health monitoring and alerting for coordinator/relay degradation.
   - **Exit criteria:** a second operator can follow the runbooks on a clean test environment and restore the coordinator without undocumented manual steps.

#### P2 — Independent assurance and release sign-off

8. **Security and resilience review**
   - Perform a threat-model review of coordinator compromise, malicious/compromised workers, relay compromise, invitation theft/replay, cloned disks, local administrator compromise, update supply chain, CA rollover and recovery.
   - Run negative tests for LAN spoofing, relay message tampering, replay, certificate substitution, privilege boundary escape, AppContainer isolation and artifact/path traversal.
   - Commission an independent security review; track findings to remediation and retest.
   - **Exit criteria:** no unresolved critical/high findings; accepted residual risks are documented and approved.

9. **Release gate and evidence**
   - Run the complete automated suite and static/security checks from a clean checkout/build environment.
   - Attach test reports for the three-PC physical matrix, installed-service lifecycle, signing verification, CA rollover and security review.
   - Update this document and `AGENT.md` with actual results, commit hashes and any deferred risks. Do not mark a gate complete based only on unit tests or a successful build.
   - **Exit criteria:** all P0 gates pass; P1 operational tooling is complete or explicitly accepted as a documented launch limitation; P2 review is signed off before production exposure.

**Current release posture:** core software capabilities for Phases 1–5 are substantially implemented and automated-test-covered, but this is not yet a production-ready fleet release. The immediate next engineering milestone should be Node CA rollover design/implementation. In parallel, schedule physical three-PC and installed-service acceptance; these are validation tasks, not substitutes for the remaining code work. Production Authenticode signing and independent security review remain mandatory release gates.

### Phase 6 -- Security and resilience release gate
- Run all security acceptance tests in Section 7.7.
- Test LAN spoofing, relay compromise, invitation replay, worker cloning, certificate expiry/revocation, coordinator rotation and recovery.
- Test network transitions, sleep/resume, DHCP changes, firewall blocks, tunnel outage and main-node restarts.
- Conduct threat review before enabling remote command execution by default.

---

## 15. Acceptance criteria

### User experience
1. Main PC still starts from the existing `start.bat`; no main-node reinstall or service migration is required.
2. Main dashboard has one **Nodes â†’ Add Computer** flow.
3. A user can install a secondary node by double-clicking one signed `RobistNodeSetup.exe`.
4. Installer requires no Python, Git, manual IP/port, API key, Cloudflare token or environment configuration.
5. The new PC appears as pending and cannot execute jobs before approval.
6. Administrator approves once; the worker becomes online without further manual configuration.
7. Windows boot, network changes, sleep/resume and main-node restarts recover automatically.
8. The user connects one MCP endpoint, regardless of fleet size.

### Architecture and operations
9. Secondary PCs run only the Node Agent, never another MCP server or Cloudflare Tunnel.
10. LAN is preferred and authenticated relay is automatic fallback.
11. Dashboard exposes hardware, status, connection path, workspaces, permissions, version and logs.
12. Signed updates, rollback, revocation and uninstall are supported.
13. Existing MCP OAuth, workspace approval, audit, write lock and local operation remain intact.

### Security
14. Coordinator identity is validated against the installer-pinned Robist trust root.
15. Coordinator identity and Node CA use separate key pairs and certificates.
16. Worker certificates are issued only after explicit approval and bind the exact worker public key.
17. Every worker connection uses TLS 1.3 mTLS and proof of private-key possession.
18. Registration/relay infrastructure cannot approve nodes, issue credentials or alter permissions.
19. Revoked, expired, replayed or mismatched identities cannot reconnect or execute jobs.
20. All security acceptance tests in Section 7.7 pass.

---

## 16. Operator guide and demo script

### Add the GPU workstation

**On main PC**
1. Double-click `start.bat` if the main MCP is not already running.
2. Open tray dashboard â†’ **Nodes â†’ Add Computer**.
3. Create the invitation and download `RobistNodeSetup.exe`.

**On GPU PC**
1. Double-click `RobistNodeSetup.exe`.
2. Accept the normal Windows service-installation prompt if shown.
3. Wait. No terminal or configuration is required.

**Back on main PC**
1. Open the pending device card.
2. Verify its displayed identity phrase/fingerprint and hardware.
3. Click **Approve node**.
4. Confirm it appears as **Online Â· LAN** or **Online Â· Relay**.

**In ChatGPT**
- Keep using the existing `https://builder-mcp.robist.com/mcp` connector.
- Ask: "Compare GPU availability across all nodes."
- Ask: "Run this ComfyUI workflow on gpu-node."

### Initial fleet

| Nickname | Hostname | Intended role |
|---|---|---|
| `main-node` | `DESKTOP-G0A9G70` | Coordinator, MCP gateway and local worker |
| `gpu-node` | `DESKTOP-B17NF50` | GPU / ComfyUI / local AI |
| `work-laptop` | `DESKTOP-RU4STFC` | Development workstation |

### If a node needs attention

The dashboard should state the problem in user language and offer a safe action:
- **Reconnecting:** wait; the agent is retrying.
- **Waiting for approval:** approve or reject on the main PC.
- **Trust verification failed:** do not bypass; inspect coordinator identity and use trusted recovery.
- **Update rolled back:** inspect diagnostics; the previous verified version remains active.
- **Access revoked:** create a new invitation and approve again only if the device is trusted.

Never ask users to copy private keys, disable Windows Firewall, accept an unknown certificate, or paste long-lived secrets into a terminal.

---

## 17. Decisions and explicit non-goals

### Decisions
- One main MCP and one public MCP endpoint.
- Main PC remains started by the existing `start.bat`.
- Secondary PC onboarding is one signed installer and one main-dashboard approval.
- Secondary nodes are lightweight Windows background agents, not MCP servers.
- LAN-first, authenticated relay fallback.
- One-time invitation is enrollment-only; explicit approval is mandatory.
- Coordinator identity key and Node CA signing key are separate.
- Robist trust root is embedded in the official installer; private root key is never deployed.
- TLS 1.3 mTLS and X.509 certificates are mandatory for worker connections.
- Main coordinator owns authorization, policy, registry and revocation.
- Existing workspace approvals and audit controls remain mandatory.

### Non-goals for the first release
- Replacing the main PC's `start.bat` workflow with a Windows service installer.
- Running a full MCP server on every secondary PC.
- Requiring users to configure network addresses, ports, certificates, Python, Git or tunnels.
- Allowing discovery or a pairing code to authorize a device by itself.
- Allowing the public relay/registration service to become a certificate authority or approval authority.
- Silent trust of changed coordinator keys.
- Automatic failover to a different worker when the requested node is offline.

---

**Implementation boundary:** Phases 1-4D are implemented in code and covered by automated tests, but physical worker/GPU acceptance remains outstanding. Phase 5 is partial: signed drain, signed staged update/rollback, fresh-identity re-pair, local credential-file cleanup, coordinator-authorized remote uninstall, proactive/recoverable worker X.509 certificate renewal, dashboard certificate lifecycle visibility and coordinated worker device-key rotation are implemented in code. Device-key rotation uses coordinator-issued single-use challenges, old/new Ed25519 dual proof, a pending Node-CA certificate, a proof-only heartbeat using the pending identity, transactional coordinator promotion and signed idempotent acknowledgement before local atomic promotion. Revocation takes precedence and returns a signed drain command even during rotation; expiry, cancellation and DPAPI staging failure preserve the active identity. LAN mTLS and HTTPS relay use the same coordinator state machine. Remote uninstall revokes first and sends a signed command on the next authenticated heartbeat; its PowerShell helper is packaged in the setup executable. Separate Node CA rollover, dashboard-guided damaged-DPAPI recovery, update progress/diagnostics/support bundle, installed-worker service teardown and physical acceptance remain outstanding. Phase 6 security/resilience acceptance is not complete. Production Authenticode signing, physical three-PC LAN/relay acceptance, installed-service token validation and independent security review remain release gates. Writable remote execution and unrestricted shell execution remain prohibited.
