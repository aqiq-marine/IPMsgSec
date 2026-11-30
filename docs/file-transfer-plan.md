# File Transfer Implementation Plan

This plan implements the file-transfer subset required for practical IP
Messenger compatibility while preserving the verified-core boundary.

## Initial vertical slice (implemented)

The first implementation slice supports bounded parsing of one regular-file
attachment offer. It does not open files, access the filesystem, create TCP
sockets, or automatically download anything.

Wire inputs follow the upstream format:

```text
message\0fileID:filename:size:mtime:fileattr[:extended-attributes]:\afileID...
```

The first slice accepts one `IPMSG_FILE_REGULAR` entry, rejects directory and
unknown extended attributes, bounds every field, and preserves the filename as
wire bytes. Filename decoding and storage-path policy belong to the outer
application layer. The parser is implemented in
`crates/protocol-core/src/attachment.rs`, and valid offers are now classified
as a typed protocol/application event. The CLI only displays the offer; it does
not download or save it yet. The application worker now has a bounded
single-file offer API and TCP serving path; receiver-side approval and storage
are now available through `ApplicationHandle::accept_file`. Accepted files are
downloaded into a same-directory temporary file, checked against the declared
size, and renamed into place without overwriting an existing destination.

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

Directory transfer, multiple-file offers, encrypted transfer, and resume are
separate milestones.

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
