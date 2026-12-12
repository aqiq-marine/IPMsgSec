# MVP Protocol Subset

## Sources

Initial protocol research uses the upstream IP Messenger protocol draft 14 (modified 2017-06-12) and upstream Windows implementation header:

- https://github.com/shirouzu/ipmsg/blob/master/protocol.txt
- https://github.com/shirouzu/ipmsg/blob/master/src/ipmsg.h

The specification states that the default TCP/UDP port is 2425, messages use UDP, and file transfer uses TCP. The command format is textual:

~~~text
version:packet-number:user-name:host-name:command:additional-data
~~~

Example from the specification:

~~~text
1:100:shirouzu:jupiter:32:Hello
~~~

The command field is a 32-bit value represented in decimal text. Its low 8 bits identify the command; upper bits are option flags. The parser must not assume every command value is supported.

## Compatibility and extension policy

IPMsgSec separates three questions that must not be conflated:

1. **Wire syntax:** can the bounded byte sequence be parsed into the common packet envelope?
2. **Implemented semantics:** does this build understand the command and the options needed to interpret it?
3. **Security policy:** is it safe for this application to act on the interpreted event?

The parser is intentionally permissive only at the envelope boundary. It validates the five header delimiters, decimal fields, protocol version, packet-size bound, and required identity-field presence. It preserves the complete 32-bit command word, the low-byte command ID, the upper option bits, and the borrowed additional-data bytes. It does not decide whether a command or option is supported.

The semantic classifier is deliberately fail-closed for operation semantics,
while capability advertisements are handled independently:

- A known command with only implemented options may become a typed protocol event.
- A known command carrying operation option bits not implemented for that command returns `ProtocolError::UnsupportedOptions { command_id, flags }`. This includes message or command semantics that IPMsgSec cannot safely perform.
- Discovery capability advertisements are classified bit-by-bit. Known but unimplemented capabilities and unknown future capability bits are retained on the peer event and do not prevent peer discovery. They never enable an outgoing feature unless that feature is implemented separately.
- An unknown command remains `CommandKind::Unsupported` and returns `ProtocolError::UnsupportedCommand`. It is never mapped to a nearby supported command.
- A malformed envelope returns a parse error, not an unsupported-feature result.
- Unsupported operation requests and malformed packets must not cause a peer/message state transition. A valid discovery envelope may update peer state while retaining inert capability advertisements.

Opaque command-specific data is handled separately from the common envelope. BR-family discovery additional data is parsed by a separate bounded command-specific parser for the legacy nickname/group fields and the documented UTF-8 metadata extension. Message additional data is accepted only for the implemented plain-text form; NUL-separated attachment/extended-message data is rejected as an unsupported message extension. No file, crypto, path, or executable semantics are inferred from opaque bytes.

This is a compatibility/security trade-off: unknown data is not mislabeled as malformed, but it is also not acted upon. Future support should add a command-specific bounded parser and tests, then produce a typed event only for the exact semantics implemented. If an extension can safely be ignored without changing the meaning of the supported base operation, that behavior must be documented and tested explicitly; it must not be inferred from the fact that a field is unknown.

### Error taxonomy

| Layer | Example | Result |
|---|---|---|
| Envelope parser | Missing delimiter, invalid decimal, oversized datagram | Structured parse error |
| Command classifier | Unknown command ID | `UnsupportedCommand` |
| Command classifier | Known command with unsupported/unknown option bits | `UnsupportedOptions` with raw flags |
| Command-specific data | NUL-separated attachment data on current SENDMSG subset | `UnsupportedMessageExtension` |
| Security/state policy | Event fails a state invariant or is not permitted | Reject without state mutation |

## MVP command subset

| Command | Value | Purpose |
|---|---:|---|
| IPMSG_BR_ENTRY | 0x00000001 (1) | Broadcast entry |
| IPMSG_BR_EXIT | 0x00000002 (2) | Broadcast departure |
| IPMSG_ANSENTRY | 0x00000003 (3) | Reply to entry |\n| IPMSG_BR_ABSENCE | 0x00000004 (4) | Presence/absence status and nickname/group update |
| IPMSG_SENDMSG | 0x00000020 (32) | Send a text message |
| IPMSG_GETABSENCEINFO | 0x00000050 (80) | Request the current absence notice text |
| IPMSG_SENDABSENCEINFO | 0x00000051 (81) | Return the current absence notice text |

These command values are confirmed in upstream src/ipmsg.h. Discovery packets retain recognized and unknown capability bits without using them as feature support; currently only `IPMSG_CAPUTF8OPT` affects outgoing text encoding. `IPMSG_ABSENCEOPT` remains a presence-state flag. `IPMSG_UTF8OPT` remains limited to SENDMSG. Other SENDMSG operation flags, including SENDCHECK, remain unsupported. BR_EXIT does not carry discovery capability advertisements. Unsupported operation combinations must never be reinterpreted as another command.

## Discovery flow

1. On startup, broadcast IPMSG_BR_ENTRY with `IPMSG_CAPUTF8OPT` to advertise UTF-8 message capability.
2. Existing peers add the entrant and reply directly with IPMSG_ANSENTRY carrying their own `IPMSG_CAPUTF8OPT` capability advertisement.
3. The new instance records each peer's advertised UTF-8 capability in its bounded peer state.
4. On shutdown, broadcast IPMSG_BR_EXIT without `IPMSG_CAPUTF8OPT`.

UDP loss is possible. The peer table is an observed peer cache, not authoritative membership. The peer table keeps one entry per identity. Repeated announcements preserve the first-seen timestamp and refresh UTF-8 capability and absence status; unknown departures are no-ops. BR_ABSENCE never triggers an ANSENTRY reply. Peer expiration and stale departure/rejoin ordering remain unspecified.

## Text messages

IPMSG_SENDMSG carries the message body in additional data. Base message send/receive uses UDP. The implemented receipt acknowledgement and read-notification paths remain bounded protocol events.

Read-notification packet numbers accept a decimal value with a trailing NUL or CR/LF terminator. Other malformed `READMSG`/`ANSREADMSG` values are reported with bounded diagnostics containing only the command, flags, additional-data length, and an eight-byte prefix; message bodies are not included.

Upstream src/ipmsg.h defines:
- IPMSG_CAPUTF8OPT = 0x01000000: UTF-8 capability advertisement.
- IPMSG_UTF8OPT = 0x00800000: UTF-8 option for a packet/message.
- IPMSG_SENDCHECKOPT = 0x00000100: request a receive check.

The CLI chooses the message encoding per destination:
- If the destination has advertised `IPMSG_CAPUTF8OPT`, send the body as UTF-8 and set `IPMSG_UTF8OPT`.
- Otherwise, encode the body as CP932 and leave `IPMSG_UTF8OPT` clear.
- The receiver chooses UTF-8 or CP932 strictly from the incoming SENDMSG option flag. It does not guess or retry with another encoding if decoding fails.
- Both encoders enforce the 4 KiB encoded-body limit, reject NUL and terminal control characters (TAB/LF are allowed), and preserve the 8 KiB datagram bound.
- Malformed UTF-8 or CP932 is reported as a decoding error; the CLI displays the raw bytes as hexadecimal rather than silently inserting replacement characters.
- A message is sent only after the explicit destination has been observed in a discovery packet, so the sender has a capability advertisement. Unknown capability is not treated as UTF-8 support.

The upstream protocol draft specifies that `IPMSG_CAPUTF8OPT` is advertised on BR_ENTRY, ANSENTRY, and BR_ABSENCE. All three commands are now classified. BR_ABSENCE is represented as a peer-presence update; `IPMSG_ABSENCEOPT` indicates absence mode, and a BR_ABSENCE packet without that flag represents a return to presence. BR-family packets must not set `IPMSG_UTF8OPT`; instead, the implementation parses the documented UTF-8 metadata extension after the legacy nickname/group area. The bounded parser recognizes `UN:`, `HN:`, `NN:`, and `GN:` lines and validates their UTF-8. Discovery metadata is compatibility-tolerant: unknown keys, malformed lines, invalid individual values, duplicate known keys, CRLF endings, and a missing final newline do not discard an otherwise valid discovery packet. Valid fields are used independently; invalid or missing fields fall back to the legacy header/additional-data values. UTF-8 validation and marker scanning are implemented directly over bounded byte slices so the parser remains compatible with Verus' supported library surface. The parsed nickname/group are exposed as borrowed values on `ProtocolEvent::PeerJoined`. The peer-table persists canonical username/hostname, UTF-8 capability, bounded recognized advertised capability bits, bounded unknown capability bits, and absence status. Only UTF-8 is currently used for outgoing behavior. Nickname and group are exposed on the protocol event but are not yet retained in the peer-table or rendered by the UI.

The current message classifier accepts `IPMSG_SENDCHECKOPT`, `IPMSG_READCHECKOPT`, and `IPMSG_SECRETOPT` as explicit message metadata and exposes them on the protocol/application event. `IPMSG_SENDCHECKOPT` produces a bounded `IPMSG_RECVMSG` response containing the original packet number. A CLI message carrying `IPMSG_READCHECKOPT` is treated as opened after display and produces a bounded `IPMSG_READMSG`; `IPMSG_READMSG` requests receive `IPMSG_ANSREADMSG`. For plain messages without `IPMSG_FILEATTACHOPT`, a NUL-separated suffix is treated as an unimplemented command extension: the bounded prefix is displayed and the suffix is ignored. Attachment packets remain strict and are parsed only when `IPMSG_FILEATTACHOPT` is present; an attachment may have an empty user-visible message, but its bounded file metadata must still be complete and valid. The official file-list wire form uses BEL (`0x07`, `FILELIST_SEPARATOR`) between attachment records; up to eight regular-file records are retained and exposed individually, while directory records, unknown extensions, and over-limit counts are rejected. Sealed-message delete notifications and retries remain separate follow-up work. The protocol-core models capability and message-encoding decisions; the encoding_rs conversion, UDP adapter, and CLI remain unverified boundaries.

For legacy file attachments, the `fileID` field is decimal text, while the
size, modification time, and attributes are hexadecimal. The TCP
`IPMSG_GETFILEDATA` request uses the original packet ID, file ID, and offset
as hexadecimal text. The attachment filename uses the same encoding as the
message: UTF-8 when `IPMSG_UTF8OPT` is set, otherwise CP932. This distinction
is required for interoperability with the official Windows client.

Absence-information requests are bounded, option-free commands. The application
responds to `IPMSG_GETABSENCEINFO` with `IPMSG_SENDABSENCEINFO`; while local
absence mode is active it returns the configured bounded notice, otherwise it
returns the compatibility text `Not absence mode`. Automatic replies to normal
`IPMSG_SENDMSG` packets and `IPMSG_AUTORETOPT` loop prevention remain outside the
current implementation.

## Parser requirements

The initial runtime parser is in `crates/protocol-core/src/parser.rs`. It currently:
- Splits only the first five ':' delimiters; the additional-data tail remains opaque and may contain colons.
- Parses version, packet number, and command as ASCII decimal numbers, with explicit overflow detection.
- Accepts protocol version 1 only.
- Requires non-empty username and hostname fields.
- Splits command into low 8-bit command ID and upper 24-bit option flags.
- Preserves unknown command IDs as `CommandKind::Unsupported` rather than mapping them to a supported command.
- Returns borrowed byte slices; it does not perform lossy UTF-8 conversion or allocate packet-controlled buffers.
- The Verus contract for delimiter search states that the returned delimiter is the first delimiter in the suffix.
- The Verus contract for decimal parsing states that successful parsing implies all bytes are ASCII decimal digits and the returned value equals the mathematical base-10 interpretation of those bytes.
- The parser's success contract states the version, identity-field, size, and command-word decomposition invariants. Option support is checked later by the semantic classifier.

The parser is written inside the Verus `verus!` macro and is a member of the runtime protocol-core crate. CI has successfully verified the Cargo-Verus target while compiling the same runtime crate; see [verification evidence](verification.md).

Additional requirements:
- Parse from a bounded byte slice; do not first convert the entire datagram using lossy UTF-8 conversion.
- Find delimiters using checked cursor arithmetic.
- Validate required header fields before constructing a typed packet.
- Reject malformed numeric fields, overflow, unsupported protocol versions, missing delimiters, and oversized datagrams with structured errors.
- Treat additional data as opaque bytes until command-specific encoding is validated.
- Account for NUL-separated extension data; do not assume the first NUL or colon always has the same meaning for every command.
- Never interpret message contents as shell commands, format strings, paths, or executable input.
- Preserve unknown command values and all option bits in the parsed packet; never reinterpret them as a supported command.
- Report known commands with unsupported option bits as `UnsupportedOptions`, not as malformed envelope syntax.
- Do not apply state transitions for unsupported commands, options, or command-specific extensions.

## Unresolved protocol decisions

- Whether entry/exit broadcasts target limited broadcast, directed broadcast, or both.
- Whether the app binds all interfaces or a selected interface.
- Exact identity-field encoding and validation.
- Non-ASCII identity/group metadata and the BR-family UTF-8 metadata extension.
- Whether empty additional data is accepted for each command.
- Packet-number generation and collision policy.
- Peer expiration and duplicate/reordered event semantics.
- First interoperability target (client and version).

Resolve each item with a protocol note, implementation test, or ADR before broadening compatibility claims.
