# Agent Notes — Fleet Phase 4D GPU Capacity Selection

Date: 2026-12-31

## Objective

Begin Phase 4D without weakening the Phase 4C execution boundary. The main coordinator must choose GPU workers from authenticated, current telemetry; it must not treat an offline, untrusted or stale worker as available. This increment is scheduling-only and does not execute GPU workloads.

## Implemented in this increment

- Added `src/remote_builder_mcp/gpu_scheduler.py`.
- Added MCP tool `select_gpu_node` to the main server.
- The selector reads the coordinator's fleet registry and ranks only online, trusted nodes with GPU telemetry no older than 60 seconds.
- The main PC samples its own GPU telemetry on demand so it remains eligible as a local worker.
- Filters include:
  - minimum free VRAM in MiB;
  - GPU model substring;
  - exact node ID;
  - maximum GPU utilization percentage;
  - maximum GPU temperature.
- Missing, malformed or impossible VRAM values are rejected. Unknown utilization/temperature values are not treated as zero load and receive a conservative score.
- The result includes the selected GPU, candidate ranking, measured capacity, telemetry age and the applied constraints.
- Selection is read-only. It does not reserve a GPU, submit a ComfyUI workflow or guarantee capacity will remain free after the response.

## Security and correctness boundaries

- Worker telemetry is accepted only after the existing signed-heartbeat validation in the coordinator.
- A stale telemetry snapshot (older than 60 seconds) is not schedulable.
- Offline, pending, rejected, revoked and untrusted nodes are excluded.
- The tool does not fall back to the main PC if a caller explicitly targets a different node ID.
- No ComfyUI HTTP endpoint is exposed to the coordinator in this increment.
- No workflow JSON, arbitrary custom-node graph, shell command, artifact path or worker filesystem access is accepted by this scheduler.
- GPU workload submission remains disabled until approved workflow templates, signed task envelopes, cancellation, reservations and bounded artifact retrieval are implemented.

## Validation

- `.venv\Scripts\python.exe -m unittest tests.test_gpu_scheduler -v`: 5 tests passed.
- `.venv\Scripts\python.exe -m unittest discover -s tests -v`: 53 tests passed, 1 skipped (symlink creation unavailable).
- Python compilation passed for `gpu_scheduler.py`, `server.py` and `test_gpu_scheduler.py`.
- MCP server import confirmed `select_gpu_node` is registered.
- `git diff --check` passed (only the pre-existing AGENT.md line-ending warning appeared).

## Remaining Phase 4D work

1. Add coordinator-owned GPU reservations/queue semantics with TTL, cancellation and stale-capacity revalidation to prevent overcommit.
2. Define a local allowlisted ComfyUI endpoint and register approved workflow templates by immutable hash. Do not accept arbitrary client-supplied workflow graphs.
3. Add worker-side signed ComfyUI submit/status/cancel tasks. Restrict prompt substitutions to explicitly declared workflow input fields.
4. Add bounded, workspace-grant-bound artifact retrieval with path validation, size limits, MIME checks and worker-signed results.
5. Add dashboard/MCP job status and audit history.
6. Test real ComfyUI submission on the physical GPU worker and validate relay/LAN behavior.

## Other outstanding fleet phases

- Phase 4C: staged writeback is not implemented; installed-service token ancestry, physical worker testing and independent review remain release gates.
- Phase 5: signed updates, certificate renewal, rollback and unattended recovery remain pending.
- Phase 6: complete security/resilience acceptance and independent review remain pending.
- Production Authenticode signing and physical three-PC acceptance remain release gates.

## Commit boundary

This increment adds GPU capacity selection, its tests, the architecture/status updates and this handoff note. Preserve unrelated working-tree changes and do not claim Phase 4D complete.


---

## 2026-12-31 — Coordinator-owned GPU VRAM reservations

### Request
Resume the multi-node fleet implementation from `docs/MULTI_NODE_FLEET_ARCHITECTURE.md`. Continue Phase 4D while preserving the main-PC control-plane model and update the architecture/status documents.

### Changes
- Added coordinator-owned `fleet_gpu_reservations` SQLite storage keyed by worker node, GPU index and MCP session.
- Added atomic reservation creation using SQLite `BEGIN IMMEDIATE`, fresh signed telemetry eligibility, and subtraction of active reservations before selecting capacity.
- Added bounded reservation TTL (30–3600 seconds), automatic expiry, owner-only release and session-scoped listing.
- Added fleet audit events for reservation and release.
- Exposed `reserve_gpu_node`, `release_gpu_reservation` and `list_gpu_reservations` MCP tools. Existing `select_gpu_node` remains a read-only capacity recommendation.
- Updated `docs/MULTI_NODE_FLEET_ARCHITECTURE.md` and `FLEET_IMPLEMENTATION_STATUS.md` to distinguish implemented reservations from the still-pending ComfyUI lifecycle.

### Verification
- Focused GPU scheduler tests: 8 passed.
- Full test suite: 56 passed, 1 skipped (symlink creation unavailable).
- Python compilation passed for the scheduler, MCP server and tests.
- MCP import confirmed all four GPU tools are registered (42 tools total).

### Remaining
- This does not reserve against VRAM consumed by unrelated local processes after the telemetry snapshot; it coordinates only Robist-managed reservations.
- Approved ComfyUI workflow templates, signed submit/progress/cancel dispatch, bounded artifact retrieval and physical GPU-worker acceptance remain pending.
- Phase 5 lifecycle/update work, Phase 6 security acceptance, production signing and physical three-PC acceptance remain outstanding.
