# Fleet Implementation Status

This repository now contains the first main-node foundation only. The main PC is represented as a persistent local coordinator/worker in the SQLite fleet registry. The existing tray dashboard exposes a Nodes tab, and the MCP server exposes `list_nodes`, `get_node_info`, and `node_health_check`.

No secondary worker is connected by this increment. Enrollment, coordinator/Node CA PKI, mTLS, LAN discovery, authenticated relay, remote job routing, installer, and signed updates remain future phases. A discovered or manually inserted device must never be treated as trusted or online without the specified cryptographic enrollment and authenticated session.

See `AGENT-fleet-foundation.md` for implementation details and validation.
