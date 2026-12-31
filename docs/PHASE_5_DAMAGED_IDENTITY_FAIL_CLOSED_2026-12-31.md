# Phase 5 — Fail-closed damaged worker identity handling

**Date:** 2026-12-31  
**Status:** Implemented detection and preservation guard; automated recovery remains pending.

## Problem

The enrollment bootstrap reused an existing `device-key.dpapi` file. If Windows DPAPI could not decrypt it, or the decrypted material was not a valid Ed25519 private key, the failure surfaced as a low-level exception. Identity replacement must never happen implicitly: generating a new key while retaining the old node ID could create a mismatched identity and bypass the coordinator's explicit pairing boundary.

## Implementation

- `node_agent.enroll._load_device_key` now validates that decrypted private-key material is exactly 32 bytes before constructing an Ed25519 key.
- Existing-key decryption or validation failures raise a user-readable `EnrollmentError`.
- The original DPAPI blob and `node-id.txt` are preserved. No replacement key is generated when an existing key file is present but unreadable or malformed.
- First-time key creation uses an atomic temporary file replacement and cleans up the temporary file on failure.
- Recovery instructions explicitly distinguish restoring the original Windows profile/DPAPI context from coordinator-authorized revocation followed by fresh pairing.

## Security boundary

This change is deliberately fail-closed. It does **not** recover a damaged DPAPI key, rotate device keys, or provide dashboard-guided repair. The operator must not delete the protected key or node ID manually. The approved fresh-pairing path remains the coordinator-controlled route after revocation.

## Tests

Added regression coverage for:
- DPAPI decryption failure.
- Decrypted key material with an invalid length.
- Preservation of the original protected blob and node ID.
- Existing approved/revoked identity lifecycle behavior.

## Remaining work

- Device-key rotation using old-key authorization, a staged replacement certificate, and promotion only after the new key proves possession.
- Main-dashboard-authorized recovery for unavailable DPAPI identity material.
- Node CA rotation.
- Dashboard diagnostics/support bundle and physical multi-PC acceptance.
- Production Authenticode signing and independent security review.
