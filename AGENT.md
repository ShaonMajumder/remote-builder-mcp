# Agent Development Record

## 2026-12-30 — Automatic Cloudflare Tunnel dependency installation

### Request
When cloudflared.exe is unavailable on Windows, automatically install it with winget install --id Cloudflare.cloudflared, then commit and push.

### Changes
- Updated scripts/run-tunnel.bat to resolve cloudflared from the project-local bin folder, common Program Files locations, the WinGet links directory, or PATH.
- If no executable is found, the launcher checks for winget.exe and installs the exact Cloudflare.cloudflared package with source/package agreement flags.
- After installation, the launcher resolves the executable again and exits with a clear diagnostic if it still cannot be found.
- Preserved the existing .env tunnel-token loading and timestamped logging behavior.
- Documented the bootstrap behavior in README.md and RELEASE_NOTES.md.

### Verification
- Reviewed the launcher and documentation changes.
- Talisman availability and Git hook configuration are checked during the commit workflow.
- A live winget installation / tunnel connection is not run as part of this code change because it would modify the workstation and start a persistent tunnel.
