# ADR 0013: Move beyond the MVP toward IP Messenger compatibility

- Status: Accepted
- Date: 2026-11-30
- Supersedes: the long-term scope implication of ADR 0003; ADR 0003 remains the historical definition of the initial MVP

## Context

IPMsgSec was intentionally started as a bounded LAN text-messaging MVP. ADR 0003
excluded file transfer, attachments, encryption, persistence, and GUI work so
that the protocol core and its verification workflow could be established
without creating a large proof boundary.

The MVP is now an insufficient long-term product objective. The project should
instead aim to become a practical, interoperable IP Messenger implementation.
However, IP Messenger is an extensible protocol with UDP messaging, TCP file
transfer, optional encodings, acknowledgements, encryption, directory
features, and implementation-specific behavior. Declaring full compatibility
without feature-level evidence would overstate the current implementation and
would conflict with the repository's verification and security rules.

## Decision

IPMsgSec adopts practical compatibility with the upstream IP Messenger
protocol and representative official clients as its long-term product goal.

Compatibility will be developed incrementally by protocol feature. Each feature
must have:

1. A documented wire-format and semantic decision.
2. A bounded parser or encoder appropriate to its command and options.
3. A separate security and resource policy review.
4. Positive, negative, truncation, and boundary tests.
5. Interoperability evidence against a named client and version, preferably
   including packet captures or an equivalent reproducible compatibility test.
6. Explicit documentation of what remains unsupported.

The initial MVP remains a completed historical milestone, not the product's
final scope. New functionality must not be added by weakening its safety
properties or by folding environmental effects into the verified protocol
core.

## Compatibility roadmap

The default implementation order is:

1. Preserve and stabilize peer discovery and UTF-8/legacy message negotiation.
2. Define message receipt semantics, duplicate suppression, bounded retries,
   and delivery status.
3. Add single-regular-file attachment offers through `IPMSG_SENDMSG` with
   `IPMSG_FILEATTACHOPT`.
4. Add bounded TCP file retrieval through `IPMSG_GETFILEDATA`, including safe
   temporary-file handling and explicit user approval before saving.
5. Add multiple-file offers and, only after a separate threat-model review,
   directory transfer through `IPMSG_GETDIRFILES`.
6. Add persistence and the desktop file-transfer UI.
7. Evaluate encryption, signatures, and encrypted file transfer as a separate
   security project; compatibility alone is not a reason to add cryptography
   without a defined trust and key-management model.
8. Add further commands and vendor extensions only when their wire semantics
   and safety policy are understood.

This order is a roadmap, not a claim that any listed feature is implemented.
The current compatibility matrix is authoritative for implementation status.

## Architectural constraints

- The verified core remains deterministic, bounded, free of I/O, and free of
  unsafe code.
- TCP sockets, filesystem access, clocks, UI interaction, and process
  lifecycle remain outside the verified core.
- Common packet parsing, command-specific parsing, semantic classification,
  and security/state policy remain separate layers.
- Unknown commands, unknown option bits, and unimplemented extensions fail
  closed unless an explicit compatibility decision documents why ignoring them
  is safe.
- File paths and file contents received from the network are never treated as
  executable input.
- File transfer must enforce limits on file size, filename length, attachment
  count, concurrent transfers, buffering, and transfer lifetime.
- Successful local socket submission is not reported as proof of remote
  delivery.
- A feature is not described as supported, secure, memory-safe, or formally
  verified beyond the exact implementation and evidence that establish the
  claim.

## Compatibility evidence policy

The project will maintain a feature matrix containing at least:

| Feature | Wire implementation | Security policy | Automated tests | External evidence | Status |
|---|---|---|---|---|---|
| Discovery | command/options and encoding | bounded peer policy | unit/integration | named client/version | per feature |
| Messaging | SENDMSG and acknowledgements | bounded body/retry policy | parser/state tests | named client/version | per feature |
| File transfer | offer/request/TCP data | path, size, timeout policy | parser/transport/storage tests | named client/version | per feature |
| Encryption | negotiated commands and algorithms | key/authentication model | crypto/protocol tests | named client/version | per feature |

Claims of “IP Messenger compatible” must identify the supported feature subset,
client versions tested, transport assumptions, and known deviations. Until a
feature has external evidence, it may be described as implemented or tested,
but not as interoperable.

## Consequences

### Positive

- The project has a clear product direction beyond the MVP.
- Compatibility work can proceed without making the verified core depend on
  sockets or the filesystem.
- File transfer and other high-risk features receive their own threat-model
  and evidence requirements.
- Partial compatibility is visible instead of being hidden behind a broad
  unsupported claim.

### Trade-offs

- The project will require more protocol documentation, compatibility tests,
  and manual testing against official clients.
- The application will temporarily support a deliberately incomplete subset of
  the upstream protocol.
- Some upstream packets may be syntactically valid but rejected because their
  semantics or security consequences are not yet implemented.
- Full protocol compatibility is not a foreseeable single change; it is a
  sequence of independently reviewable milestones.

## Verification and testing

For every compatibility milestone:

- Run the repository-pinned Rust and Verus checks for every changed proof
  target.
- Keep proof evidence separate from Rust test and interoperability evidence.
- Test malformed input, truncation at every relevant byte boundary, empty and
  maximum-size values, overflow, duplicate/reordered events, and rejected
  transitions.
- Add loopback tests for transport composition and manual or automated tests
  against the selected external client.
- Update the compatibility matrix and protocol documentation in the same
  change.

This ADR does not claim that IPMsgSec is currently compatible with the full IP
Messenger protocol. It changes the long-term objective and the process by which
compatibility claims may be made.

## References

- [ADR 0003: Restrict MVP to LAN peer discovery and plain-text messaging](0003-mvp-scope.md)
- [ADR 0012: Separate wire parsing, semantic support, and security policy](0012-protocol-compatibility-policy.md)
- [MVP protocol subset and extension policy](../protocol.md)
- [Security model](../security-model.md)
- [Verification strategy](../verification.md)
- [Upstream IP Messenger protocol draft 14](https://github.com/shirouzu/ipmsg/blob/master/protocol.txt)
- [Upstream IP Messenger protocol header](https://github.com/shirouzu/ipmsg/blob/master/src/ipmsg.h)
