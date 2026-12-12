# File Transfer Implementation Plan

This plan implements the file-transfer subset required for practical IP
Messenger compatibility while preserving the verified-core boundary.

## Initial vertical slice (implemented)

The first implementation slice supports bounded parsing of regular-file
attachment offers. It does not open files, access the filesystem, create TCP
sockets, or automatically download anything.

Wire inputs follow the upstream format:

```text
message\0fileID:filename:size:mtime:fileattr[:extended-attributes]:\afileID...
```

The parser accepts up to eight `IPMSG_FILE_REGULAR` entries separated by the
upstream BEL (`0x07`) file-list separator, rejects directory and unknown
extended attributes, bounds every field, and preserves filenames as wire
bytes. Filename decoding and storage-path policy belong to the outer
application layer. The parser is implemented in
`crates/protocol-core/src/attachment.rs`, and valid offers are now classified
as a typed protocol/application event. The CLI can optionally download and
save offers through the application worker, which has a bounded
per-file offer state and a TCP serving path; receiver-side approval and storage
are now available through `ApplicationHandle::accept_file`. Accepted files are
downloaded into a same-directory temporary file, checked against the declared
size, and renamed into place without overwriting an existing destination.

The Windows-first desktop UI now exposes the sending half of this subset. The
user selects one file through the Tauri native dialog and the selected path is
passed to `ApplicationHandle::send_file`; the worker validates that it is a
regular file, sends the bounded offer, and serves the subsequent TCP request.
The desktop UI now also supports manual saving of received offers and optional
automatic saving. Automatic saving is disabled by default, uses a configurable
download directory, rejects unsafe Windows filenames, avoids overwriting by
selecting a numbered destination, and retains the same temporary-file and
declared-size checks as the application worker.
The CLI supports the same application-layer transfer paths with
`--auto-save-dir` for automatic receive-side saving and `--send-file` for
single-file sending to each `--send-to` target. CLI file offers use the
optional `--message` as their display text and otherwise use a fixed non-empty
fallback message required by the IP Messenger wire format.
The TCP request parser accepts the official trailing empty field variant, and
the sender keeps the offer packet ID separate from the attachment file ID.

## Subsequent slices

1. Classify `IPMSG_SENDMSG | IPMSG_FILEATTACHOPT` into a typed file-offer event.
2. Add a bounded TCP request parser for `packetID:fileID:offset`.
3. Add a TCP sender with offer expiry, peer/request correlation, timeouts, and
   bounded concurrency.
4. Add receiver approval, temporary-file storage, size verification, and
   atomic finalization.
5. Add application and desktop events for offer, progress, cancellation, and
   failure.
6. Validate against the official Windows client and record evidence in the
   compatibility matrix.

The bounded TCP request parser is implemented in
`crates/protocol-core/src/file_request.rs`. TCP stream framing and filesystem
access remain unimplemented and stay outside protocol-core. The common packet
validation entry point is `classify_file_data_request`; it requires the TCP
adapter to provide exactly one bounded packet and deliberately does not guess
whether EOF, newline, or another mechanism frames the stream.

Directory transfer, encrypted transfer, resume, and sending multiple files
from the application API are separate milestones. Receiving offers exposes all
bounded entries; each entry is independently keyed for later TCP acceptance.

## Security limits

The implementation must bound file size, filename length, attachment count,
TCP request length, concurrent transfers, buffering, offer lifetime, and I/O
timeouts. Network filenames must never be joined directly to a destination
path. The receiver must use a temporary file and reject traversal, absolute
paths, control characters, reserved Windows names, and symlink escapes.

## Evidence

Parser tests and Verus results are proof/test evidence for the protocol core;
loopback TCP tests and tests against an official client are separate transport
and interoperability evidence. No broader compatibility claim is made until
the relevant client/version and feature subset are recorded.

## Confirmed reference-client differences

The official Windows client has two legacy representation details that are not
obvious from the protocol draft:

1. It emits the attachment `fileID` in the UDP offer as decimal and keeps the
   value within a 30-bit range.
2. It uses the same numeric value as hexadecimal in the TCP
   `packetID:fileID:offset` request.

The TCP request also arrives from an ephemeral source port. Implementations
must correlate it with the UDP offer by source IP, packet ID, and file ID; the
UDP source port must not be reused as part of the TCP peer key. This behavior
was confirmed by a live local test against the official Windows client.
