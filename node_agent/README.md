# Robist Node Agent — Enrollment Bootstrap

This is the Phase 2 enrollment-only client. It is not yet the persistent worker service.

## Main PC workflow

1. Start the existing main PC using `start.bat`.
2. Open the tray dashboard → **Nodes** → **Add Computer**.
3. Save the one-time `robist-node-invitation.json` file.
4. Record the full SHA-256 coordinator fingerprint shown by the main dashboard.
5. Securely transfer the invitation file to the intended secondary PC.

The invitation expires after 10 minutes, is single-use, and grants enrollment only. It does not grant command execution.

## Secondary PC enrollment (development bootstrap)

The current development bootstrap requires Windows and Python with the repository requirements installed. This is temporary until the signed `RobistNodeSetup.exe` installer is delivered.

Run:

```powershell
python enroll.py .\robist-node-invitation.json --verify-coordinator-fingerprint <SHA256_FROM_MAIN_DASHBOARD>
```

The fingerprint must be compared with the value shown on the main PC. Do not copy the fingerprint from the invitation itself as the trust decision.

The client:
- validates the coordinator certificate fingerprint and invitation signature;
- validates the separate Node CA certificate;
- creates a stable device ID and Ed25519 key locally;
- protects the device private key using Windows DPAPI;
- signs proof of private-key possession;
- submits the enrollment request to the main PC;
- waits for approval and verifies the signed provisioning envelope;
- stores the worker certificate and public trust certificates locally.

Default state directory: `%LOCALAPPDATA%\Robist\NodeAgent`. The enrollment bootstrap and future service must use a compatible Windows user identity for DPAPI key access; service-account migration requires a separately secured key-protection design.

## Current limitations

- Enrollment and provisioning only; no persistent mTLS session or heartbeat.
- No LAN discovery or Cloudflare relay fallback.
- No Windows service, installer, tray UI, automatic updates or rollback.
- No remote command, file, test, GPU or desktop execution.
- Approved status is not Online status.
- The coordinator currently uses a self-signed identity and explicit fingerprint-pinning ceremony. Production Robist-root-signed coordinator identity requires the separate offline trust-root signing operation.
