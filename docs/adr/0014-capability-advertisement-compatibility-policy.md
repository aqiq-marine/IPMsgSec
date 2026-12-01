# ADR 0014: Preserve capability advertisements for compatibility

## Context

The MVP protocol classifier rejects a complete packet when a known command
contains an option bit that is not implemented for that command. This is a
safe default, but it prevents interoperability with conventional IP Messenger
clients whose `BR_ENTRY`, `ANSENTRY`, or `BR_ABSENCE` packets advertise several
capabilities at once.

For example, a peer may advertise file-transfer, encryption, image, or future
capabilities even when IPMsgSec currently implements only UTF-8 negotiation.
Discarding the entire discovery packet also discards capabilities that are
already understood, such as `IPMSG_CAPUTF8OPT`, and prevents the peer from
being added to the observed-peer table.

ADR 0012 remains the governing policy for command semantics: unknown or
unsupported behavior must not be inferred or executed. The compatibility
requirement is specifically to distinguish capability advertisement from a
request to perform an unsupported operation.

## Decision

IPMsgSec will move beyond the MVP's all-or-nothing handling of capability
advertisements.

For discovery and other explicitly capability-advertising commands:

1. The wire parser continues to preserve the complete command word and raw
   option flags.
2. Recognized capabilities are classified individually.
3. Capabilities that are known by the protocol but not implemented by
   IPMsgSec are retained as advertised capabilities, but never used to select
   an unsupported operation.
4. Unknown capability bits are retained as opaque unknown bits for diagnostics
   and future compatibility work, but do not affect state or behavior.
5. The peer event may be emitted when the packet's common envelope and
   discovery semantics are valid, even if it contains unimplemented or unknown
   capability bits.
6. Only capabilities supported by the current implementation may influence
   outgoing behavior. Unknown capability is never treated as support.
7. Flags that require additional operation behavior, such as encryption,
   password protection, or attachments on a message, remain rejected until
   their command-specific implementation and security policy are complete.
   `IPMSG_SENDCHECKOPT` and `IPMSG_SECRETOPT` are accepted as bounded message
   metadata. `IPMSG_SENDCHECKOPT` produces a bounded `IPMSG_RECVMSG` response;
   sealed-message lifecycle actions remain explicitly unimplemented and are
   not implied by acceptance.

The protocol model will distinguish at least these concepts:

```text
raw_flags
recognized_advertised_capabilities
implemented_capabilities
unknown_capability_bits
```

The peer table will initially continue to use only implemented capability
state, including UTF-8 support. Additional advertised capabilities may be
stored in bounded fields before their corresponding feature is implemented.

This decision supersedes the capability-advertisement portion of ADR 0012's
current all-options-rejected behavior. ADR 0012's separation of wire parsing,
semantic support, and security policy remains in force for operation-request
flags and command-specific data.

## Consequences

### Positive

- Standard IP Messenger discovery packets are not discarded merely because
  they advertise future or currently unsupported capabilities.
- UTF-8 capability negotiation continues to work when the same packet also
  advertises file, encryption, or image support.
- The raw advertisement is available for diagnostics and later feature work.
- Unknown capabilities cannot silently enable unsupported behavior.

### Trade-offs

- Capability classification becomes more explicit and command-specific.
- The peer model needs bounded storage for advertised and unknown flags.
- Accepting a discovery packet does not imply support for every advertised
  feature; callers must consult implemented capability state.
- Interoperability claims still require tests against named IP Messenger
  clients and versions.

## Verification and testing

The implementation must add tests for:

- a discovery packet with only supported capabilities;
- a discovery packet with known but unimplemented capabilities;
- a discovery packet with unknown future bits;
- mixed supported, known-unimplemented, and unknown bits;
- preservation of raw flags and unknown bits;
- peer-state updates using only implemented capabilities;
- outgoing UTF-8 selection when unknown capabilities are also present;
- rejection of operation-request flags whose semantics are not implemented;
- no state mutation for malformed discovery data;
- bounded storage and arithmetic for all retained capability data.

The protocol-core proof boundary remains unchanged. Proofs must establish that
unknown capability bits cannot influence a supported state transition or
outgoing operation. UDP behavior, client interoperability, and external
capability correctness remain outside the formal proof boundary and require
separate integration evidence.

## References

- [ADR 0012: Separate wire parsing, semantic support, and security policy](0012-protocol-compatibility-policy.md)
- [ADR 0013: Move beyond the MVP toward IP Messenger compatibility](0013-move-beyond-mvp-toward-ip-messenger-compatibility.md)
- [MVP protocol subset and extension policy](../protocol.md)
- [Upstream IP Messenger protocol draft 14](https://github.com/shirouzu/ipmsg/blob/master/protocol.txt)
