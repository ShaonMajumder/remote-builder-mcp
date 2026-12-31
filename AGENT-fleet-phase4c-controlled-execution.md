# Agent Notes — Fleet Phase 4C Controlled Read-Only Execution

Date: 2026-12-31

## Objective

Implement the next main-PC-controlled fleet capability after Phase 4B remote file operations: dispatch a narrowly authorized executable job to an approved secondary worker and return a signed result. Do not introduce an arbitrary shell or give a worker an independent authorization authority.

## Implemented

### Main coordinator
- Added `src/remote_builder_mcp/fleet_execution.py`.
- Added SQLite grant and job registries: `fleet_remote_execution_grants` and `fleet_remote_execution_jobs`.
- Execution grants are separate from file grants and bind one approved online worker, one live main-side workspace approval, one MCP session, one worker-local workspace root, an exact absolute executable allowlist, a maximum runtime and an expiry.
- Shell/script-host executables are denied. UNC paths, drive roots, parent traversal, relative executables, non-.exe paths and oversized argument lists are rejected.
- Added coordinator-signed, node-bound, short-lived execution task envelopes and worker-signed result verification.
- Added result replay handling, bounded result validation, grant revocation, cancellation requests and audit events.
- Heartbeats prioritize pending file tasks before execution tasks. While a worker reports an active execution job, the coordinator does not dispatch another job and can return a cancellation request.
- Added MCP tools: `grant_remote_execution`, `remote_execute`, `get_remote_execution_job`, `cancel_remote_execution`, `list_remote_execution_grants`, `revoke_remote_execution`.

### Worker
- Added `node_agent/execution.py` for Windows execution policy, AppContainer API structures, workspace validation and temporary ACL helpers.
- Added `node_agent/appcontainer_runtime.py` for process creation with bounded stdout/stderr pipes.
- Added `node_agent/execution_dispatch.py` with coordinator-signature validation, exact executable/argument validation, worker result signing, replay cache and a background `ExecutionRunner`.
- Integrated execution task/result fields into both LAN mTLS and signed HTTPS relay heartbeats in `node_agent/agent.py`.
- The worker starts the process suspended and verifies the Windows process token is an AppContainer, has zero capabilities and has Low integrity before resuming it.
- The approved workspace receives read/execute only. A private temporary profile is writable. The child receives a minimal environment and only stdin/stdout/stderr handles.
- A Job Object applies process-count, memory, CPU-time and kill-on-close limits. Output is captured through pipes with a combined 64 KiB cap. Timeout, cancellation and output overflow terminate the job.
- The worker continues heartbeats during execution and caches completed job IDs before returning signed results.

## Deliberate safety limits

- Writable execution grants are rejected. Workspace writeback is not implemented; the worker process cannot write to the approved workspace.
- Do not describe this as unrestricted remote command execution. Only an exact allowlisted executable path plus a bounded argv array is accepted. Interactive shells and script-host executables are denied.
- The Node Agent service itself remains LocalSystem for service/transport and workspace ACL management. The child process uses a per-job AppContainer token derived from that service token; this is not a separately provisioned non-admin logon account.
- AppContainer token verification, empty capabilities, Low integrity, no loopback networking, inability to read service-state files and inability to change workspace ACLs are covered by Windows tests. The actual installed service-origin token and broker/service attack surface still require independent review on a secondary PC.
- Writable workspace staging/writeback, mutating pytest workflows, desktop/process control and GPU execution remain pending.

## Validation

- Full test suite: 48 tests passed, 1 skipped (symlink creation unavailable in this environment).
- Windows AppContainer tests cover:
  - AppContainer token, zero capabilities and Low integrity;
  - loopback network denial;
  - inability to read service-state files;
  - inability to change workspace ACLs;
  - 64 KiB bounded output;
  - process cancellation;
  - shell denial and writable-mode rejection.
- Fleet execution tests cover:
  - exact executable allowlists and path traversal rejection;
  - coordinator-signed task validation and tamper rejection;
  - worker-signed result verification and replay handling;
  - heartbeat dispatch/result acknowledgement;
  - cancellation and grant revocation;
  - background runner state until result acknowledgement.
- TLS 1.3 integration test covers file task followed by execution task dispatch and worker-signed execution result over the existing mTLS session.
- Python compilation and `git diff --check` passed.
- MCP server import confirmed all six execution tools register as callable functions.
- Rebuilt unsigned development artifacts:
  - `dist/RobistNodeAgent.exe`: 18,485,423 bytes; SHA-256 `2BDE31A9E96396D8D5B8490C8113A75EC996C4061A83CA0BDB91B12304334886`.
  - `dist/RobistNodeSetup.exe`: 34,957,869 bytes; SHA-256 `F2CB57D98E3BD5C0BCC082DF2EDFA77C8B1F6D8F918FB89EB4E57D320F4D6549`.
  - `dist/build-info.json` reports `unsigned-development-build`.
  - PyInstaller archive inspection confirmed `node_agent.appcontainer_runtime`, `node_agent.execution` and `node_agent.execution_dispatch` are bundled and the diagnostic AppContainer probe is excluded.

## Remaining work / release gates

1. Implement staged workspace writeback with safe merge semantics before enabling writable jobs.
2. Validate process-tree descendant termination and grant expiry/revocation during a live job.
3. Validate LAN and relay execution against the two physical secondary PCs.
4. Review the AppContainer token derived from the installed LocalSystem service and its broker/service attack surface; do not claim a separate non-admin account.
5. Add independent Windows security review and Phase 6 acceptance.
6. Implement Phase 4D GPU workload orchestration and Phase 5 signed updates, renewal, rollback and recovery.
7. Obtain Authenticode signing infrastructure before production distribution.

## Commit boundary

Include only Phase 4C source, tests, build-script exclusion of the diagnostic probe, documentation and this agent note. Preserve unrelated existing working-tree changes such as `AGENT.md`, `node_agent/_appcontainer_probe.py` and screenshots.
