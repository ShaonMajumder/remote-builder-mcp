# Phase 4D ComfyUI Workload Lifecycle - Implementation Report

**Date:** 2026-12-31
**Status:** Implemented in code; physical GPU-worker acceptance pending
**Scope:** Coordinator workflow templates/jobs, signed worker dispatch, progress, cancellation and bounded output artifacts.

## Delivered

### Coordinator
- Added `src/remote_builder_mcp/fleet_comfyui.py` with SQLite-backed template/job state.
- Template registration is tied to a live workspace approval and MCP session.
- Restricts workflow graphs to six reviewed built-in ComfyUI node classes and exact input schemas. Custom nodes are rejected.
- Supports explicit parameter bindings for prompts, seed, steps, CFG, image dimensions and batch size. Unbound parameters cannot be changed at submission.
- Submission requires an online, trusted, non-revoked worker plus a live, session-owned GPU reservation and workspace approval covering the requested timeout and safety margin.
- Signs short-lived, node-bound task envelopes; validates worker-signed progress/results; supports queueing, status retrieval, cancellation, revocation, expiry and reservation release.
- Rejects malformed image artifacts and validates allowed MIME, magic bytes, byte count, SHA-256, filename and total transfer size.
- Does not redispatch an orphaned dispatched job after worker restart; it fails the job and releases its reservation to avoid duplicate ComfyUI prompt execution.

### Worker and transports
- Added `node_agent/comfyui_dispatch.py` with coordinator-signature validation and local ComfyUI API dispatch.
- Worker API access is pinned to `http://127.0.0.1:8188`; coordinator tasks cannot provide a host or endpoint. The local HTTP request explicitly bypasses environment proxy configuration.
- Worker validates task node identity, signature, validity window, workflow graph size, allowed node classes and exact input schemas.
- Worker handles cancellation through a prompt-specific ComfyUI interrupt (so it does not interrupt unrelated local prompts), retrieves at most four PNG/JPEG/WebP images and 1.5 MB total, validates output names/subfolders and signs the result with its enrolled device key.
- Integrated ComfyUI job/result/progress/cancel fields into both HTTPS relay and LAN TLS heartbeat paths in `node_agent/agent.py`, `fleet_security.py`, `fleet_transport.py` and `server.py`.

### MCP tools
- `register_comfyui_workflow_template`
- `list_comfyui_workflow_templates`
- `revoke_comfyui_workflow_template`
- `submit_comfyui_workflow`
- `get_comfyui_job`
- `cancel_comfyui_job`

## Security and resource constraints
- No arbitrary ComfyUI custom-node execution.
- No task-controlled ComfyUI endpoint; only worker-local loopback API.
- Strict graph/node/input allowlist and declared parameter binding.
- Node-bound coordinator signatures and worker-signed progress/results.
- Session ownership for templates, jobs and GPU reservations.
- Workspace approval and GPU reservation must remain valid for the requested timeout plus 30 seconds.
- Maximum four image artifacts and 1.5 MB aggregate per job.
- Queued cancellation, queued expiry, template revocation and terminal result release reservations.
- A worker restart fails a dispatched job instead of replaying a possibly accepted prompt.

## Tests and validation
- Focused ComfyUI tests: **9 passed**.
- Full repository unittest discovery: **65 passed, 1 skipped**. The skipped test requires symlink creation, unavailable in this environment.
- Python compilation passed for all modified and newly added Python modules.
- `pytest` is not installed in the project virtual environment; `unittest discover -s tests -v` is the repository validation used here.
- `git diff --check` passed before final staging.

## Changed files
- `src/remote_builder_mcp/fleet_comfyui.py` (new)
- `node_agent/comfyui_dispatch.py` (new)
- `tests/test_fleet_comfyui.py` (new)
- `src/remote_builder_mcp/fleet_security.py`
- `src/remote_builder_mcp/fleet_transport.py`
- `src/remote_builder_mcp/server.py`
- `node_agent/agent.py`
- `docs/MULTI_NODE_FLEET_ARCHITECTURE.md`
- `AGENT.md`

## Remaining acceptance work
- Run a real ComfyUI workflow on the physical GPU worker, including actual checkpoint/model and image output retrieval.
- Verify LAN and HTTPS relay operation with the installed worker service.
- Inject service restart, cancellation and network interruption during active generation.
- Complete independent security review and physical fleet acceptance.

**Commit:** recorded in the repository history after the implementation commit.
**Push:** not performed; do not push unless explicitly requested.
