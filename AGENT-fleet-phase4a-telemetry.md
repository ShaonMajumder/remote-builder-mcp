# Agent Development Record — Phase 4A Remote Hardware and Health Telemetry

Date: 2026-12-31

## Objective

Implement Phase 4A so the main PC receives signed, bounded hardware and health snapshots from secondary Windows workers over the existing Phase 3 authenticated LAN and HTTPS relay heartbeat channels. The main PC remains the only MCP endpoint and authoritative registry.

## Implemented

- Added node_agent/telemetry.py to collect bounded CPU model/core count/utilization, RAM capacity/usage, up to eight disk volumes, up to eight NVIDIA GPUs (VRAM, utilization and temperature), process count and top ten process resource summaries.
- Process command lines, environment variables, file contents and user documents are not collected.
- Added psutil>=6.0.0 as an explicit dependency; NVIDIA metrics use a bounded nvidia-smi query with a three-second timeout.
- Updated worker LAN and HTTPS relay heartbeat envelopes to include the telemetry snapshot.
- Worker Ed25519 signature covers the exact telemetry object, heartbeat protocol, node ID, timestamp and nonce.
- Updated the main TLS transport and relay endpoint to forward telemetry into the same coordinator verification path.
- Added strict coordinator-side schema, timestamp, numeric, list-count and 8 KiB payload validation.
- Added telemetry_json and telemetry_at registry columns with backward-compatible SQLite schema migration.
- Persisted only coordinator-validated telemetry after certificate, worker identity, signature and replay checks succeed.
- Added get_fleet_telemetry MCP read tool and telemetry-backed remote node_health_check.
- Updated Nodes dashboard with CPU/RAM utilization, GPU names, telemetry timestamp and read-only remote health display.
- Updated architecture, fleet status, README and release notes.

## Security and operational boundaries

- Telemetry is accepted only through existing authenticated worker identity flows.
- A heartbeat signature cannot be reused with modified telemetry.
- Replayed heartbeat nonces, revoked/expired workers, malformed values, stale snapshots and oversized telemetry are rejected.
- Process command lines and file contents are excluded.
- No remote shell, file, test, desktop, process-control or GPU-workload execution was introduced.
- Existing workspace approval, write-lock and audit controls are unchanged.
- Physical validation on DESKTOP-B17NF50 and DESKTOP-RU4STFC remains pending.

## Validation

- .venv\Scripts\python.exe -m unittest discover -s tests -v: 21 tests passed.
- `.venv\Scripts\python.exe -m unittest discover -s tests -v`: 21 tests passed, including TLS 1.3 LAN transport carrying signed telemetry, tamper rejection and collector bounds.
- `py_compile` for touched Python modules: passed.
- `git diff --check`: passed.
- Rebuilt `dist/RobistNodeAgent.exe` (18,414,511 bytes) and `dist/RobistNodeSetup.exe` (34,887,608 bytes); build metadata confirms `unsigned-development-build`.
- Smoke-tested the packaged agent service CLI. Physical three-PC telemetry acceptance remains pending.
- Three-PC LAN/relay telemetry acceptance remains pending.

## Next steps

1. Rebuild RobistNodeAgent.exe and RobistNodeSetup.exe as unsigned development artifacts unless an organization-issued Authenticode certificate is configured.
2. Install the rebuilt agent on the GPU PC and work laptop.
3. Confirm fresh telemetry for both nodes through get_fleet_telemetry and the Nodes dashboard over LAN and relay.
4. Proceed to Phase 4B remote file operations only after workspace and path policy parity is designed and tested.
