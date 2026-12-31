# Phase 5 Worker Certificate Renewal — 2026-12-31

**Status:** Implemented in coordinator and worker code; physical installed-service acceptance pending.

**Commit:** `c7cd7b0` (`feat(fleet): renew worker certificates safely`).

## Delivered

- Proactive renewal begins when the registered worker certificate has 30 days or less remaining and the worker has no active job or unacknowledged result. This avoids interrupting result acknowledgement.
- The coordinator issues a new 90-day client certificate for the same approved Ed25519 device key and Robist node URI identity.
- Renewal is two-phase. The coordinator stores a pending certificate and keeps the current credential authoritative. The same pending certificate is re-offered on every authenticated heartbeat until the worker presents it. Only then does the coordinator promote the new certificate and clear pending fields.
- The complete renewal envelope is covered by the coordinator signature on the normal heartbeat acknowledgement. The worker validates coordinator response signature, Node CA signature, issuer, serial, node SAN, client-auth EKU, device public-key fingerprint and validity bounds.
- Worker state metadata is atomically written first, then the new certificate is installed with an atomic file replacement. The agent ends the current LAN/relay heartbeat session and reloads the installed identity before reconnecting.
- If the current certificate has expired, the exact certificate still stored in the coordinator registry can authenticate a recovery heartbeat over the HTTPS relay when accompanied by a fresh Ed25519 device-key signature. The recovery response carries only the renewal envelope; it does not accept telemetry, results or dispatch work, and does not mark the worker online. Expired credentials cannot use LAN mTLS; the worker's normal LAN-first loop falls back to relay.
- Revoked workers are not renewed and continue to receive only their signed drain/uninstall control response.
- Added schema migration columns for pending certificate PEM, serial, issue time and expiry.

## Retry and trust properties

- A lost response does not invalidate the old credential. The coordinator retains it and returns the same pending certificate again.
- The replacement cannot be promoted by an untrusted party; the worker must prove possession of the registered device private key using the new certificate.
- Old certificate is no longer accepted after the new one has been presented and promoted.
- Renewal does not rotate the Ed25519 device key, node ID, coordinator identity key or Node CA. Device-key/CA rotation and recovery from damaged DPAPI key material remain separate work.

## Automated verification

Certificate-renewal tests added to tests/test_fleet_security.py cover:
1. Proactive renewal with coordinator signature verification and unchanged device identity.
2. Renewal waits until active jobs/results are clear.
3. Lost-response retry returns the same pending certificate, and promotion occurs only after the replacement is presented.
4. Expired certificate recovers over relay without accepting telemetry or marking the node online.
5. Expired certificate cannot recover over LAN.
6. Worker rejects a renewal envelope bound to a different device key.

Full unittest discovery: **92 passed, 1 skipped** (symlink creation unavailable). Python compilation passed for the modified coordinator/worker modules and the updated fleet-security test module. Windows PyInstaller build **1.2.6** completed; the setup archive includes both PowerShell helpers and the update ZIP contains exactly the worker executable. The artifacts remain unsigned development builds.

## Remaining acceptance gates

- Test automatic renewal and expired-relay recovery on an installed Windows service, including TLS session reconnect and service restart behavior.
- Device-key rotation, Node CA rotation, and damaged DPAPI key/corrupted-state recovery.
- Dashboard certificate-expiry visibility, renewal diagnostics and a secret-scrubbed support bundle.
- Physical three-PC LAN/relay acceptance, production Authenticode signing and independent security review.

No production signing or physical installed-worker test is claimed by this increment.
