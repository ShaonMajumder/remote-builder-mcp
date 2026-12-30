# Agent Notes — Main-Node Fleet Foundation

Date: 2026-12-31

## Objective
Implement the first main-PC foundation described by `docs/MULTI_NODE_FLEET_ARCHITECTURE.md` while preserving the existing `start.bat`, MCP endpoint, OAuth flow, workspace approval gates, and write lock.

## Implemented
- Added `src/remote_builder_mcp/fleet.py` with SQLite-backed `fleet_nodes`, `fleet_settings`, and `fleet_events` tables.
- Added a persistent local main-node ID and main-node inventory (hostname, OS, CPU count, best-effort RAM/GPU inventory, capabilities, local policy).
- Added MCP tools `list_nodes`, `get_node_info`, and `node_health_check`.
- Added a Nodes tab to the existing tray dashboard with node inventory, details, refresh, and main-node health check.
- Documented the new MCP tools in README.md.
- Added focused tests in `tests/test_fleet.py`.

## Validation
- `python -m pytest -q tests/test_fleet.py`: 4 passed.
- `python -m py_compile src/remote_builder_mcp/fleet.py src/remote_builder_mcp/server.py src/remote_builder_mcp/tray_dashboard.py`: passed.
- Full `run_pytest` collection is currently blocked because the system Python used by the tool does not have the `mcp` package installed. The repository's configured runtime/venv must be used to validate the existing `test_open_app.py` suite.

## Explicitly not implemented yet
- Secondary-node agent/service or `RobistNodeSetup.exe` installer.
- Invitation, cryptographic enrollment, coordinator identity, Node CA, mTLS, revocation.
- LAN discovery, authenticated Cloudflare relay, reconnect/heartbeat transport.
- Remote worker job routing and remote file/command execution.
- Signed agent updates and rollback.

The dashboard and MCP tools must not claim that a secondary node is online until the authenticated agent transport exists. Existing workspace approvals remain mandatory for local execution.

## Next implementation sequence
1. Coordinator identity and separate certificate-authority signing infrastructure, with protected Windows key storage and migration tests.
2. Enrollment invitation + pending-node approval state machine.
3. Authenticated outbound worker channel (LAN first) and explicit node session registry.
4. Hardware heartbeat and remote health only after mTLS validation.
5. Per-node workspace grants and job dispatch; no fallback to main when a requested worker is offline.
6. Relay fallback, installer/service, signed updates, revocation, and security acceptance tests.
