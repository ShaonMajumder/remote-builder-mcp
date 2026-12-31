# Agent Development Record — Phase 4C Execution Security Gate

Date: 2026-12-31

## Context

Phase 4B remote file operations are implemented in code and committed as `4954c8f`. The architecture roadmap's next phase is controlled remote execution, but the existing Windows Node Agent is installed as a LocalSystem service.

## Decision

Do not expose arbitrary remote shell/command execution under the current LocalSystem service identity. A workspace approval and file grant are not an OS-level sandbox; setting the child process working directory to the approved root does not prevent a command from reading or writing outside that directory. A denylist is not a security boundary.

Phase 4C remains pending until the worker has a separately designed and tested non-administrator execution identity or equivalent Windows isolation boundary.

## Required implementation before enabling remote commands

1. Select and validate the worker execution principal (e.g. a dedicated non-admin service identity, restricted token, or AppContainer); do not assume LocalService alone provides workspace confinement.
2. Define ACL provisioning for approved worker workspace roots so the execution identity receives only the minimum required read/write rights.
3. Keep coordinator signing keys, worker private keys, DPAPI blobs, service configuration and system environment secrets inaccessible to the execution identity.
4. Launch processes with explicit executable/argument handling where possible, a fixed working directory, sanitized environment and no inherited privileged handles.
5. Use Windows Job Objects or equivalent process-tree containment for CPU/memory/process limits, timeout and reliable cancellation.
6. Add a separate execution grant, distinct from file-read/write grants, tied to a live MCP session and approval. Recheck the global write lock at dispatch.
7. Add negative tests proving commands cannot escape the granted root, read service secrets, survive cancellation or execute after grant expiry/revocation.
8. Only then add remote command and pytest MCP tools and package the updated worker.

## Current scope

- Phase 4B tree/search/read/write/edit/diff operations remain enabled through approval-backed grants.
- Phase 4C remote command execution, pytest and process control remain disabled.
- Phase 4D GPU workload orchestration remains pending.
- Physical worker acceptance and production Authenticode signing remain separate release gates.

## Validation / commit boundary

This record documents a security design gate only; no remote command execution code was added. Preserve the existing Phase 4B implementation and commit boundary. Do not alter unrelated pre-existing `AGENT.md` or screenshot changes.
