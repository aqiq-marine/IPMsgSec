# ADR 0015: IP Messenger file-transfer interoperability boundary

## Status

Accepted

## Context

IPMsgSec receives and sends the UDP file offer, then transfers one regular file
over TCP. Official IP Messenger implementations use a hex-encoded
`packetID:fileID:offset` GETFILEDATA extension, may include a trailing field
separator, and may set the UTF-8 option on the request. The offer packet ID and
attachment file ID are independent protocol fields.

## Decision

1. Accept GETFILEDATA with either three fields or one trailing empty field.
2. Permit `IPMSG_UTF8OPT` on GETFILEDATA; reject other unimplemented options.
3. Allocate and correlate offer packet IDs and attachment file IDs separately.
   Attachment IDs use the reference Windows client's legacy representation:
   a bounded 30-bit numeric value rendered as decimal in the UDP offer and
   returned as hexadecimal in GETFILEDATA.
4. Match TCP requests by observed source IP, offer packet ID, and file ID.
5. Send and receive the file body as an unframed byte stream after complete
   request validation.
6. Keep encrypted file transfer out of the plaintext milestone. Detect and
   report unsupported encryption requests rather than silently downgrading.
7. Keep temporary-file creation, declared-size checks, filename policy, and
   atomic rename outside the verified protocol core.

## Consequences

The plaintext single-regular-file path interoperated in a live test with the
official Windows client on the local machine after the legacy file-ID fix.
Multiple files,
directories, resume policy, encryption, signatures, and whole-application
interoperability remain separate milestones. Compilation and tests do not
constitute formal verification of socket or filesystem behavior.
