# Phase 5 — Worker certificate lifecycle visibility (2026-12-31)

## Scope
Implemented the next small dashboard-diagnostics increment after proactive worker certificate renewal. This does not claim device-key or Node CA rotation is complete.

## Changes
- Added `fleet_security.get_node_credential_status(db_path, node_id)`.
- Returns only non-secret lifecycle metadata: `missing`, `valid`, `expiring`, `expired`, or `revoked`; remaining days; pending renewal flag and pending expiry.
- The Nodes dashboard includes the selected worker's certificate status, remaining validity and whether a replacement is staged.
- Certificate PEM, device private keys and other secret material are never exposed by this status view.
- Added regression coverage for valid, expiring, staged-renewal and revoked states.

## Verification
- Focused regression: **1 passed**.
- Python compilation passed for `fleet_security.py`, `tray_dashboard.py` and `test_fleet_security.py`.
- Full unittest discovery: **95 passed, 1 skipped** (symlink creation unavailable).

## Still outstanding
- Coordinated worker device-key rotation with old/new key proof and safe certificate promotion.
- Node CA rotation and worker trust-chain rollover.
- Dashboard-guided recovery for damaged DPAPI identity material.
- Dashboard update progress/logs and secret-scrubbed support bundle.
- Physical three-PC LAN/relay, installed-service lifecycle, Authenticode and independent security acceptance.

## Commit
Pending verification and commit.
