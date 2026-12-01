# Architecture Decision Records

ADRs record durable decisions about architecture, dependencies, security boundaries, and project scope.

## Status values

- **Proposed:** under discussion; not yet adopted.
- **Accepted:** current decision.
- **Superseded:** replaced by a later ADR.
- **Rejected:** considered and declined.

Accepted ADRs should generally not be edited to rewrite history. Add a new ADR that supersedes the old one.

## Index

| ADR | Title | Status |
|---|---|---|
| [0001](0001-rust-and-verus.md) | Rust and Verus as implementation/verification foundation | Accepted |
| [0002](0002-verified-core-boundary.md) | Isolate a pure verified protocol core | Accepted |
| [0003](0003-mvp-scope.md) | Restrict MVP to LAN peer discovery and plain-text messaging | Accepted |
| [0004](0004-no-unsafe-in-core.md) | Prohibit unsafe Rust in the verified core | Accepted |
| [0005](0005-explicit-ipv4-discovery-destinations.md) | Require explicit IPv4 discovery destinations | Accepted |
| [0006](0006-conservative-ascii-messaging.md) | Use a conservative ASCII-only text-message subset | Superseded |
| [0007](0007-utf8-negotiation-before-app-layer.md) | Implement UTF-8 capability negotiation before the application layer | Accepted |
| [0008](0008-shared-application-layer.md) | Introduce a shared UI-independent application facade | Accepted |
| [0009](0009-single-owner-session-worker.md) | Use a single-owner worker for session lifecycle and event distribution | Accepted |
| [0010](0010-tauri-desktop-and-tray-lifecycle.md) | Use a Windows-first Tauri desktop shell with tray-resident lifecycle | Accepted |
| [0011](0011-desktop-application-session-integration.md) | Integrate the desktop client through the shared application worker | Accepted |
| [0012](0012-protocol-compatibility-policy.md) | Separate wire parsing, semantic support, and security policy | Accepted |
| [0013](0013-move-beyond-mvp-toward-ip-messenger-compatibility.md) | Move beyond the MVP toward IP Messenger compatibility | Accepted |
| [0014](0014-capability-advertisement-compatibility-policy.md) | Preserve capability advertisements for compatibility | Accepted |

When a decision changes, add a new numbered ADR and update this index.
