//! Pure conversion from parsed wire packets into protocol-level events.
//!
//! This module deliberately keeps identity and message data borrowed. It does
//! not perform I/O, mutate peer state, decode text, or interpret command data
//! beyond the command identifier already classified by the parser.

use crate::attachment::{AttachmentList, AttachmentParseError, parse_attachment_offer};
use crate::discovery_metadata::parse_discovery_data_tolerant;
use crate::file_request::{FileDataRequest, FileRequestParseError, parse_file_data_request};
use crate::parser::{CommandKind, Packet};
use crate::state::MAX_IDENTITY_BYTES;
use vstd::prelude::*;

verus! {

/// Maximum plain-text body size for the initial message subset.
pub const MAX_MESSAGE_BODY_BYTES: usize = 4 * 1024;

/// IPMSG_CAPUTF8OPT: advertised in BR_ENTRY and ANSENTRY command words.
pub const IPMSG_CAPUTF8OPT: u32 = 0x0100_0000;

/// IPMSG_ABSENCEOPT: peer is currently in absence mode.
pub const IPMSG_ABSENCEOPT: u32 = 0x0000_0100;

/// IPMSG_UTF8OPT: marks a message body encoded as UTF-8.
pub const IPMSG_UTF8OPT: u32 = 0x0080_0000;
/// Request an IPMSG_RECVMSG receipt for a SENDMSG packet.
pub const IPMSG_SENDCHECKOPT: u32 = 0x0000_0100;
/// Mark a message as sealed; opening/deletion notifications are not yet sent.
pub const IPMSG_SECRETOPT: u32 = 0x0000_0200;
/// Request a read/open notification for a SENDMSG packet.
pub const IPMSG_READCHECKOPT: u32 = 0x0010_0000;
pub const IPMSG_READMSG: u8 = 0x30;
pub const IPMSG_ANSREADMSG: u8 = 0x32;
pub const IPMSG_GETABSENCEINFO: u8 = 0x50;
pub const IPMSG_SENDABSENCEINFO: u8 = 0x51;

/// IPMSG_FILEATTACHOPT: the SENDMSG additional data contains attachments.
pub const IPMSG_FILEATTACHOPT: u32 = 0x0020_0000;

/// Capability bits defined for discovery advertisements. These are retained
/// even when the corresponding feature is not implemented by IPMsgSec.
pub const DISCOVERY_KNOWN_CAPABILITY_FLAGS: u32 = IPMSG_CAPUTF8OPT;

/// Text encoding selected by the wire-level UTF-8 option.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MessageEncoding {
    Cp932,
    Utf8,
}

/// Distinguishes an unsolicited discovery announcement from its reply.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeerJoinKind {
    BroadcastEntry,
    AnswerEntry,
    BroadcastAbsence,
}

/// A byte-exact peer identity borrowed from a parsed packet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerIdentity<'a> {
    username: &'a [u8],
    hostname: &'a [u8],
}

impl<'a> PeerIdentity<'a> {
    /// Validate and construct a borrowed peer identity.
    pub fn new(
        username: &'a [u8],
        hostname: &'a [u8],
    ) -> (result: Result<Self, ProtocolError>)
        ensures
            match result {
                Ok(identity) => peer_identity_well_formed(&identity),
                Err(_) => true,
            }
    {
        make_identity(username, hostname)
    }

    pub fn username(&self) -> &'a [u8] {
        self.username
    }

    pub fn hostname(&self) -> &'a [u8] {
        self.hostname
    }
}

/// A semantic event represented by a supported packet.
// The attachment list is a fixed-capacity array by design: keeping this event
// Copy and allocation-free is more important here than minimizing enum size.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProtocolEvent<'a> {
    PeerJoined {
        identity: PeerIdentity<'a>,
        kind: PeerJoinKind,
        supports_utf8: bool,
        advertised_capabilities: u32,
        unknown_capability_bits: u32,
        is_absent: bool,
        nickname: Option<&'a [u8]>,
        group: Option<&'a [u8]>,
    },
    PeerDeparted(PeerIdentity<'a>),
    MessageReceived {
        packet_id: u64,
        sender: PeerIdentity<'a>,
        body: &'a [u8],
        encoding: MessageEncoding,
        send_check_requested: bool,
        read_check_requested: bool,
        sealed: bool,
    },
    MessageRead {
        packet_id: u64,
        reader: PeerIdentity<'a>,
        answer_requested: bool,
    },
    FileOfferReceived {
        packet_id: u64,
        sender: PeerIdentity<'a>,
        message: &'a [u8],
        encoding: MessageEncoding,
        send_check_requested: bool,
        attachments: AttachmentList<'a>,
    },
    AbsenceInfoRequested { requester: PeerIdentity<'a> },
    AbsenceInfoReceived { sender: PeerIdentity<'a>, body: &'a [u8] },
}

/// A parsed packet that cannot be represented by the current protocol model.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProtocolError {
    InvalidIdentity,
    UnsupportedCommand(u8),
    InconsistentPacket,
    /// A READMSG/ANSREADMSG packet did not contain a bounded decimal packet
    /// number. The prefix is limited to eight bytes and is intended only for
    /// diagnostics; message bodies are never included here.
    MalformedReadNotification {
        command_id: u8,
        flags: u32,
        additional_len: usize,
        prefix: [u8; 8],
        prefix_len: u8,
    },
    /// A recognized command carries option bits whose semantics are not implemented.
    /// The raw flags remain available on the parsed Packet for diagnostics or future support.
    UnsupportedOptions { command_id: u8, flags: u32 },
    EmptyMessageBody,
    MessageBodyTooLong,
    UnsupportedMessageExtension,
    InvalidAttachment,
    InvalidFileDataRequest,
    InvalidDiscoveryExtension,
}

fn read_notification_diagnostic(
    command_id: u8,
    flags: u32,
    additional_data: &[u8],
) -> ProtocolError {
    let mut prefix = [0_u8; 8];
    let prefix_len = additional_data.len().min(prefix.len());
    prefix[..prefix_len].copy_from_slice(&additional_data[..prefix_len]);
    ProtocolError::MalformedReadNotification {
        command_id,
        flags,
        additional_len: additional_data.len(),
        prefix,
        prefix_len: prefix_len as u8,
    }
}

fn parse_read_notification_id(
    command_id: u8,
    flags: u32,
    additional_data: &[u8],
) -> (result: Result<u64, ProtocolError>)
    requires
        additional_data.len() <= usize::MAX as int,
{
    let end = additional_data
        .iter()
        .position(|byte| matches!(byte, 0 | b'\r' | b'\n'))
        .unwrap_or(additional_data.len());
    if additional_data[end..]
        .iter()
        .any(|byte| !matches!(byte, 0 | b'\r' | b'\n'))
    {
        return Err(read_notification_diagnostic(
            command_id,
            flags,
            additional_data,
        ));
    }
    crate::parser::parse_decimal(&additional_data[..end]).map_err(|_| {
        read_notification_diagnostic(command_id, flags, additional_data)
    })
}

pub closed spec fn peer_identity_well_formed(identity: &PeerIdentity) -> bool {
    identity.username@.len() > 0
        && identity.username@.len() <= MAX_IDENTITY_BYTES as int
        && identity.hostname@.len() > 0
        && identity.hostname@.len() <= MAX_IDENTITY_BYTES as int
}

pub closed spec fn protocol_event_well_formed(event: &ProtocolEvent) -> bool {
    match event {
        ProtocolEvent::PeerJoined { identity, .. } =>
            peer_identity_well_formed(identity),
        ProtocolEvent::PeerDeparted(identity) =>
            peer_identity_well_formed(identity),
        ProtocolEvent::MessageReceived { sender, .. } =>
            peer_identity_well_formed(sender),
        ProtocolEvent::MessageRead { reader, .. } =>
            peer_identity_well_formed(reader),
        ProtocolEvent::FileOfferReceived { sender, .. } =>
            peer_identity_well_formed(sender),
        ProtocolEvent::AbsenceInfoRequested { requester } =>
            peer_identity_well_formed(requester),
        ProtocolEvent::AbsenceInfoReceived { sender, .. } =>
            peer_identity_well_formed(sender),
    }
}

/// Construct an identity only when it satisfies the peer-table bounds.
fn make_identity<'a>(
    username: &'a [u8],
    hostname: &'a [u8],
) -> (result: Result<PeerIdentity<'a>, ProtocolError>)
    ensures
        match result {
            Ok(identity) => peer_identity_well_formed(&identity),
            Err(_) => true,
        }
{
    if username.is_empty()
        || hostname.is_empty()
        || username.len() > MAX_IDENTITY_BYTES
        || hostname.len() > MAX_IDENTITY_BYTES
    {
        return Err(ProtocolError::InvalidIdentity);
    }

    let identity = PeerIdentity { username, hostname };
    assert(peer_identity_well_formed(&identity));
    Ok(identity)
}

/// Convert a parsed packet into a protocol event.
///
/// This function is deterministic and allocation-free. Additional data for
/// discovery commands is intentionally left uninterpreted until its grammar
/// is specified. Message bodies remain opaque borrowed bytes.
pub fn classify_packet<'a>(
    packet: &Packet<'a>,
) -> (result: Result<ProtocolEvent<'a>, ProtocolError>)
    ensures
        match result {
            Ok(event) => protocol_event_well_formed(&event),
            Err(_) => true,
        }
{
    assert(packet.additional_data.len() <= usize::MAX as int);
    let command_id = (packet.command_word & 0xff) as u8;
    let command_matches = match packet.command {
        CommandKind::BroadcastEntry => command_id == 1,
        CommandKind::BroadcastExit => command_id == 2,
        CommandKind::AnswerEntry => command_id == 3,
        CommandKind::BroadcastAbsence => command_id == 4,
        CommandKind::SendMessage => command_id == 32,
        CommandKind::ReadMessage => command_id == IPMSG_READMSG,
        CommandKind::AnswerReadMessage => command_id == IPMSG_ANSREADMSG,
        CommandKind::GetAbsenceInfo => command_id == 0x50,
        CommandKind::SendAbsenceInfo => command_id == 0x51,
        CommandKind::Unsupported(expected) => command_id == expected,
    };
    if !command_matches || packet.option_flags != (packet.command_word & !0xffu32) {
        return Err(ProtocolError::InconsistentPacket);
    }

    let message_body = if let CommandKind::SendMessage = packet.command {
        if packet.option_flags
            & !(IPMSG_UTF8OPT
                | IPMSG_CAPUTF8OPT
                | IPMSG_FILEATTACHOPT
                | IPMSG_SENDCHECKOPT
                | IPMSG_SECRETOPT
                | IPMSG_READCHECKOPT)
            != 0
        {
            return Err(ProtocolError::UnsupportedOptions {
                command_id,
                flags: packet.option_flags,
            });
        }
        let is_file_offer = packet.option_flags & IPMSG_FILEATTACHOPT != 0;
        if packet.additional_data.is_empty() && !is_file_offer {
            return Err(ProtocolError::EmptyMessageBody);
        }
        let mut nul_index = 0usize;
        while nul_index < packet.additional_data.len()
            invariant nul_index <= packet.additional_data.len(),
            decreases packet.additional_data.len() - nul_index,
        {
            if packet.additional_data[nul_index] == 0 {
                break;
            }
            nul_index += 1;
        }
        let message_body = if nul_index < packet.additional_data.len() {
            if packet.option_flags & IPMSG_FILEATTACHOPT != 0 {
                &packet.additional_data[..nul_index]
            } else {
                // Plain-text compatibility mode: preserve the displayable
                // prefix while leaving the unsupported suffix uninterpreted.
                &packet.additional_data[..nul_index]
            }
        } else {
            packet.additional_data
        };
        if message_body.is_empty() && !is_file_offer {
            return Err(ProtocolError::EmptyMessageBody);
        }
        if message_body.len() > MAX_MESSAGE_BODY_BYTES {
            return Err(ProtocolError::MessageBodyTooLong);
        }
        message_body
    } else {
        packet.additional_data
    };

    if matches!(packet.command, CommandKind::GetAbsenceInfo | CommandKind::SendAbsenceInfo)
        && packet.option_flags != 0
    {
        return Err(ProtocolError::UnsupportedOptions { command_id, flags: packet.option_flags });
    }

    let supports_utf8 = match packet.command {
        CommandKind::BroadcastEntry | CommandKind::AnswerEntry | CommandKind::BroadcastAbsence => {
            packet.option_flags & IPMSG_CAPUTF8OPT != 0
        }
        CommandKind::BroadcastExit => {
            if packet.option_flags != 0 {
                return Err(ProtocolError::UnsupportedOptions {
                    command_id,
                    flags: packet.option_flags,
                });
            }
            false
        }
        _ => false,
    };

    let is_absent = packet.option_flags & IPMSG_ABSENCEOPT != 0;
    let advertised_capabilities = match packet.command {
        CommandKind::BroadcastEntry | CommandKind::AnswerEntry | CommandKind::BroadcastAbsence =>
            packet.option_flags & DISCOVERY_KNOWN_CAPABILITY_FLAGS,
        _ => 0,
    };
    let unknown_capability_bits = match packet.command {
        CommandKind::BroadcastEntry | CommandKind::AnswerEntry | CommandKind::BroadcastAbsence =>
            packet.option_flags & !(DISCOVERY_KNOWN_CAPABILITY_FLAGS | IPMSG_ABSENCEOPT),
        _ => 0,
    };
    let discovery_data = match packet.command {
        CommandKind::BroadcastEntry | CommandKind::AnswerEntry | CommandKind::BroadcastAbsence =>
            Some(parse_discovery_data_tolerant(packet.additional_data)),
        _ => None,
    };
    let username = match discovery_data { Some(data) => data.username.unwrap_or(packet.username), None => packet.username };
    let hostname = match discovery_data { Some(data) => data.hostname.unwrap_or(packet.hostname), None => packet.hostname };
    let identity = make_identity(username, hostname)?;
    let nickname = match discovery_data { Some(data) => match data.nickname { Some(value) => Some(value), None => data.legacy_nickname }, None => None };
    let group = match discovery_data { Some(data) => match data.group { Some(value) => Some(value), None => data.legacy_group }, None => None };

    let event = match packet.command {
        CommandKind::BroadcastEntry =>
            ProtocolEvent::PeerJoined {
                identity,
                kind: PeerJoinKind::BroadcastEntry,
                supports_utf8,
                advertised_capabilities,
                unknown_capability_bits,
                is_absent,
                nickname,
                group,
            },
        CommandKind::AnswerEntry =>
            ProtocolEvent::PeerJoined {
                identity,
                kind: PeerJoinKind::AnswerEntry,
                supports_utf8,
                advertised_capabilities,
                unknown_capability_bits,
                is_absent,
                nickname,
                group,
            },
        CommandKind::BroadcastAbsence =>
            ProtocolEvent::PeerJoined {
                identity,
                kind: PeerJoinKind::BroadcastAbsence,
                supports_utf8,
                advertised_capabilities,
                unknown_capability_bits,
                is_absent,
                nickname,
                group,
            },
        CommandKind::BroadcastExit =>
            ProtocolEvent::PeerDeparted(identity),
        CommandKind::SendMessage => {
            let encoding = if packet.option_flags & IPMSG_UTF8OPT != 0 {
                MessageEncoding::Utf8
            } else {
                MessageEncoding::Cp932
            };
            if packet.option_flags & IPMSG_FILEATTACHOPT != 0 {
                let offer = parse_attachment_offer(packet.additional_data).map_err(|error| match error {
                    AttachmentParseError::MissingMessage
                    | AttachmentParseError::MissingField
                    | AttachmentParseError::EmptyField
                    | AttachmentParseError::InvalidDecimal
                    | AttachmentParseError::InvalidHex
                    | AttachmentParseError::NumericOverflow
                    | AttachmentParseError::FilenameTooLong
                    | AttachmentParseError::InvalidFilenameEscape
                    | AttachmentParseError::UnsupportedFileKind
                    | AttachmentParseError::UnsupportedExtension
                    | AttachmentParseError::MultipleAttachments => ProtocolError::InvalidAttachment,
                })?;
                ProtocolEvent::FileOfferReceived {
                    packet_id: packet.packet_number,
                    sender: identity,
                    message: offer.message,
                    encoding,
                    send_check_requested: packet.option_flags & IPMSG_SENDCHECKOPT != 0,
                    attachments: offer.attachments,
                }
            } else {
                ProtocolEvent::MessageReceived {
                    packet_id: packet.packet_number,
                    sender: identity,
                    body: message_body,
                    encoding,
                    send_check_requested: packet.option_flags & IPMSG_SENDCHECKOPT != 0,
                    read_check_requested: packet.option_flags & IPMSG_READCHECKOPT != 0,
                    sealed: packet.option_flags & IPMSG_SECRETOPT != 0,
                }
            }
        }
        CommandKind::ReadMessage | CommandKind::AnswerReadMessage => {
            if packet.command == CommandKind::ReadMessage
                && packet.option_flags & !IPMSG_READCHECKOPT != 0
            {
                return Err(ProtocolError::UnsupportedOptions {
                    command_id,
                    flags: packet.option_flags,
                });
            }
            let packet_id = parse_read_notification_id(
                command_id,
                packet.option_flags,
                packet.additional_data,
            )?;
            ProtocolEvent::MessageRead {
                packet_id,
                reader: identity,
                answer_requested: packet.command == CommandKind::ReadMessage
                    && packet.option_flags & IPMSG_READCHECKOPT != 0,
            }
        }
        CommandKind::GetAbsenceInfo => ProtocolEvent::AbsenceInfoRequested { requester: identity },
        CommandKind::SendAbsenceInfo => ProtocolEvent::AbsenceInfoReceived {
            sender: identity,
            body: packet.additional_data,
        },
        CommandKind::Unsupported(command_id) =>
            return Err(ProtocolError::UnsupportedCommand(command_id)),
    };

    assert(protocol_event_well_formed(&event));
    Ok(event)
}

/// Validate a TCP `IPMSG_GETFILEDATA` packet after its common envelope has
/// been framed by the transport boundary.
///
/// TCP stream framing is intentionally not inferred here. The caller must
/// provide exactly one bounded IPMSG packet and the transport must ensure that
/// the packet came from the expected peer.
pub fn classify_file_data_request<'a>(
    packet: &Packet<'a>,
) -> Result<(PeerIdentity<'a>, FileDataRequest), ProtocolError> {
    if (packet.command_word & 0xff) as u8 != 0x60
        || packet.option_flags != (packet.command_word & !0xffu32)
        || (packet.option_flags != 0 && packet.option_flags != IPMSG_UTF8OPT)
    {
        return Err(ProtocolError::UnsupportedOptions {
            command_id: (packet.command_word & 0xff) as u8,
            flags: packet.option_flags,
        });
    }
    let identity = make_identity(packet.username, packet.hostname)?;
    let request = parse_file_data_request(packet.additional_data).map_err(|error| match error {
        FileRequestParseError::Empty
        | FileRequestParseError::MissingField
        | FileRequestParseError::ExtraField
        | FileRequestParseError::InvalidHex
        | FileRequestParseError::NumericOverflow => ProtocolError::InvalidFileDataRequest,
    })?;
    Ok((identity, request))
}

} // verus!

#[cfg(test)]
mod tests {
    use super::*;

    fn packet<'a>(
        username: &'a [u8],
        hostname: &'a [u8],
        command: CommandKind,
        additional_data: &'a [u8],
    ) -> Packet<'a> {
        Packet {
            version: 1,
            packet_number: 7,
            username,
            hostname,
            command_word: match command {
                CommandKind::BroadcastEntry => 1,
                CommandKind::BroadcastExit => 2,
                CommandKind::AnswerEntry => 3,
                CommandKind::BroadcastAbsence => 4,
                CommandKind::SendMessage => 32,
                CommandKind::ReadMessage => 0x30,
                CommandKind::AnswerReadMessage => 0x32,
                CommandKind::GetAbsenceInfo => 0x50,
                CommandKind::SendAbsenceInfo => 0x51,
                CommandKind::Unsupported(id) => id as u32,
            },
            command,
            option_flags: 0,
            additional_data,
        }
    }

    #[test]
    fn classifies_broadcast_entry_with_its_join_kind() {
        let parsed = packet(b"alice", b"workstation", CommandKind::BroadcastEntry, b"");
        assert_eq!(
            classify_packet(&parsed),
            Ok(ProtocolEvent::PeerJoined {
                identity: PeerIdentity {
                    username: b"alice",
                    hostname: b"workstation",
                },
                kind: PeerJoinKind::BroadcastEntry,
                supports_utf8: false,
                advertised_capabilities: 0,
                unknown_capability_bits: 0,
                is_absent: false,
                nickname: None,
                group: None,
            })
        );
    }

    #[test]
    fn classifies_answer_entry_with_its_join_kind() {
        let parsed = packet(b"alice", b"workstation", CommandKind::AnswerEntry, b"");
        assert_eq!(
            classify_packet(&parsed),
            Ok(ProtocolEvent::PeerJoined {
                identity: PeerIdentity {
                    username: b"alice",
                    hostname: b"workstation",
                },
                kind: PeerJoinKind::AnswerEntry,
                supports_utf8: false,
                advertised_capabilities: 0,
                unknown_capability_bits: 0,
                is_absent: false,
                nickname: None,
                group: None,
            })
        );
    }

    #[test]
    fn classifies_broadcast_exit_as_departure() {
        let parsed = packet(b"alice", b"workstation", CommandKind::BroadcastExit, b"");
        assert_eq!(
            classify_packet(&parsed),
            Ok(ProtocolEvent::PeerDeparted(PeerIdentity {
                username: b"alice",
                hostname: b"workstation",
            }))
        );
    }

    #[test]
    fn classifies_absence_info_request_and_response() {
        let request = packet(b"alice", b"workstation", CommandKind::GetAbsenceInfo, b"");
        assert!(matches!(
            classify_packet(&request),
            Ok(ProtocolEvent::AbsenceInfoRequested { requester })
                if requester.username() == b"alice" && requester.hostname() == b"workstation"
        ));

        let response = packet(
            b"alice",
            b"workstation",
            CommandKind::SendAbsenceInfo,
            b"Please contact me later",
        );
        assert!(matches!(
            classify_packet(&response),
            Ok(ProtocolEvent::AbsenceInfoReceived { sender, body })
                if sender.username() == b"alice" && body == b"Please contact me later"
        ));
    }

    #[test]
    fn rejects_absence_info_options() {
        let mut request = packet(b"alice", b"pc", CommandKind::GetAbsenceInfo, b"");
        request.command_word = 0x1000_0050;
        request.option_flags = 0x1000_0000;
        assert_eq!(
            classify_packet(&request),
            Err(ProtocolError::UnsupportedOptions {
                command_id: 0x50,
                flags: 0x1000_0000,
            })
        );
    }

    #[test]
    fn preserves_message_body_as_borrowed_opaque_bytes() {
        let body = b"hello:\xff:world";
        let parsed = packet(b"alice", b"workstation", CommandKind::SendMessage, body);
        let event = classify_packet(&parsed).unwrap();
        match event {
            ProtocolEvent::MessageReceived {
                sender,
                body: actual,
                encoding,
                ..
            } => {
                assert_eq!(encoding, MessageEncoding::Cp932);
                assert_eq!(sender.username(), b"alice");
                assert_eq!(sender.hostname(), b"workstation");
                assert_eq!(actual, body);
                assert_eq!(actual.as_ptr(), body.as_ptr());
            }
            other => panic!("unexpected event: {other:?}"),
        }
    }

    #[test]
    fn rejects_send_message_with_unimplemented_option_flags() {
        let mut parsed = packet(b"alice", b"workstation", CommandKind::SendMessage, b"hello");
        parsed.command_word = 0x0400_0020;
        parsed.option_flags = 0x0400_0000;
        assert_eq!(
            classify_packet(&parsed),
            Err(ProtocolError::UnsupportedOptions {
                command_id: 32,
                flags: 0x0400_0000,
            })
        );
    }

    #[test]
    fn rejects_empty_and_oversized_message_bodies() {
        let empty = packet(b"alice", b"workstation", CommandKind::SendMessage, b"");
        assert_eq!(
            classify_packet(&empty),
            Err(ProtocolError::EmptyMessageBody)
        );

        let oversized = [b'a'; MAX_MESSAGE_BODY_BYTES + 1];
        let too_long = packet(
            b"alice",
            b"workstation",
            CommandKind::SendMessage,
            &oversized,
        );
        assert_eq!(
            classify_packet(&too_long),
            Err(ProtocolError::MessageBodyTooLong)
        );

        let extension = packet(
            b"alice",
            b"workstation",
            CommandKind::SendMessage,
            b"body\0attachment",
        );
        assert!(matches!(
            classify_packet(&extension),
            Ok(ProtocolEvent::MessageReceived { body, .. }) if body == b"body"
        ));
    }

    #[test]
    fn classifies_a_regular_file_offer_without_opening_or_decoding_a_path() {
        let mut parsed = packet(
            b"alice",
            b"workstation",
            CommandKind::SendMessage,
            b"see file\x002:report::2026.txt:10:5:1:\x07",
        );
        parsed.command_word = IPMSG_FILEATTACHOPT | 32;
        parsed.option_flags = IPMSG_FILEATTACHOPT;
        assert!(matches!(
            classify_packet(&parsed),
            Ok(ProtocolEvent::FileOfferReceived {
                message,
                attachments,
                encoding: MessageEncoding::Cp932,
                ..
            }) if message == b"see file"
                && attachments.count() == 1
                && attachments.get(0).unwrap().file_id == 2
                && attachments.get(0).unwrap().filename == b"report::2026.txt"
                && attachments.get(0).unwrap().size == 0x10
        ));
    }

    #[test]
    fn classifies_a_file_offer_without_a_message_body() {
        let mut parsed = packet(
            b"alice",
            b"workstation",
            CommandKind::SendMessage,
            b"\x001:report.txt:10:5:1:",
        );
        parsed.command_word = IPMSG_FILEATTACHOPT | 32;
        parsed.option_flags = IPMSG_FILEATTACHOPT;
        assert!(matches!(
            classify_packet(&parsed),
            Ok(ProtocolEvent::FileOfferReceived {
                message,
                attachments,
                ..
            }) if message.is_empty()
                && attachments.count() == 1
                && attachments.get(0).unwrap().filename == b"report.txt"
                && attachments.get(0).unwrap().size == 0x10
        ));
    }

    #[test]
    fn classifies_a_get_file_data_request_after_transport_framing() {
        let parsed = Packet {
            version: 1,
            packet_number: 9,
            username: b"alice",
            hostname: b"workstation",
            command_word: 0x60,
            command: CommandKind::Unsupported(0x60),
            option_flags: 0,
            additional_data: b"2:10:20",
        };
        let (identity, request) = classify_file_data_request(&parsed).unwrap();
        assert_eq!(identity.username(), b"alice");
        assert_eq!(request.packet_id, 2);
        assert_eq!(request.file_id, 0x10);
        assert_eq!(request.offset, 0x20);
    }

    #[test]
    fn accepts_utf8_flag_on_a_get_file_data_request() {
        let parsed = Packet {
            version: 1,
            packet_number: 9,
            username: b"alice",
            hostname: b"workstation",
            command_word: IPMSG_UTF8OPT | 0x60,
            command: CommandKind::Unsupported(0x60),
            option_flags: IPMSG_UTF8OPT,
            additional_data: b"2:10:20",
        };
        assert!(classify_file_data_request(&parsed).is_ok());
    }

    #[test]
    fn rejects_inconsistent_command_word_and_classification() {
        let mut parsed = packet(b"alice", b"workstation", CommandKind::BroadcastEntry, b"");
        parsed.command_word = 32;
        assert_eq!(
            classify_packet(&parsed),
            Err(ProtocolError::InconsistentPacket)
        );

        let mut parsed = packet(b"alice", b"workstation", CommandKind::BroadcastEntry, b"");
        parsed.option_flags = 0x0100_0000;
        assert_eq!(
            classify_packet(&parsed),
            Err(ProtocolError::InconsistentPacket)
        );
    }

    #[test]
    fn accepts_common_read_notification_terminators() {
        for suffix in [b"\0".as_slice(), b"\r\n".as_slice()] {
            let mut read = packet(b"alice", b"pc", CommandKind::ReadMessage, b"7");
            let mut body = b"7".to_vec();
            body.extend_from_slice(suffix);
            read.additional_data = &body;
            read.command_word = IPMSG_READCHECKOPT | IPMSG_READMSG as u32;
            read.option_flags = IPMSG_READCHECKOPT;
            assert!(matches!(
                classify_packet(&read),
                Ok(ProtocolEvent::MessageRead { packet_id: 7, .. })
            ));
        }
    }

    #[test]
    fn rejects_unsupported_command_without_reinterpreting_it() {
        let parsed = packet(
            b"alice",
            b"workstation",
            CommandKind::Unsupported(231),
            b"ignored",
        );
        assert_eq!(
            classify_packet(&parsed),
            Err(ProtocolError::UnsupportedCommand(231))
        );
    }

    #[test]
    fn rejects_empty_identity_components() {
        for (username, hostname) in [(b"".as_slice(), b"pc".as_slice()), (b"alice", b"")] {
            let parsed = packet(username, hostname, CommandKind::BroadcastEntry, b"");
            assert_eq!(
                classify_packet(&parsed),
                Err(ProtocolError::InvalidIdentity)
            );
        }
    }

    #[test]
    fn rejects_identity_components_over_peer_table_limit() {
        let oversized = [b'x'; MAX_IDENTITY_BYTES + 1];
        let parsed = packet(&oversized, b"pc", CommandKind::BroadcastEntry, b"");
        assert_eq!(
            classify_packet(&parsed),
            Err(ProtocolError::InvalidIdentity)
        );

        let parsed = packet(b"alice", &oversized, CommandKind::BroadcastEntry, b"");
        assert_eq!(
            classify_packet(&parsed),
            Err(ProtocolError::InvalidIdentity)
        );
    }

    #[test]
    fn accepts_identity_components_at_exact_limit() {
        let exact = [b'x'; MAX_IDENTITY_BYTES];
        let parsed = packet(&exact, &exact, CommandKind::BroadcastEntry, b"");
        let event = classify_packet(&parsed).unwrap();
        match event {
            ProtocolEvent::PeerJoined { identity, .. } => {
                assert_eq!(identity.username().len(), MAX_IDENTITY_BYTES);
                assert_eq!(identity.hostname().len(), MAX_IDENTITY_BYTES);
            }
            other => panic!("unexpected event: {other:?}"),
        }
    }

    #[test]
    fn accepts_utf8_capability_on_entry_and_answer_entry_only() {
        let mut entry = packet(b"alice", b"workstation", CommandKind::BroadcastEntry, b"");
        entry.command_word = 0x0100_0001;
        entry.option_flags = IPMSG_CAPUTF8OPT;
        assert!(matches!(
            classify_packet(&entry),
            Ok(ProtocolEvent::PeerJoined {
                supports_utf8: true,
                ..
            })
        ));

        let mut answer = packet(b"alice", b"workstation", CommandKind::AnswerEntry, b"");
        answer.command_word = 0x0100_0003;
        answer.option_flags = IPMSG_CAPUTF8OPT;
        assert!(matches!(
            classify_packet(&answer),
            Ok(ProtocolEvent::PeerJoined {
                supports_utf8: true,
                ..
            })
        ));

        let mut exit = packet(b"alice", b"workstation", CommandKind::BroadcastExit, b"");
        exit.command_word = 0x0100_0002;
        exit.option_flags = IPMSG_CAPUTF8OPT;
        assert_eq!(
            classify_packet(&exit),
            Err(ProtocolError::UnsupportedOptions {
                command_id: 2,
                flags: IPMSG_CAPUTF8OPT,
            })
        );
    }

    #[test]
    fn recognizes_utf8_and_legacy_message_encodings() {
        let body = "こんにちは".as_bytes();
        let mut utf8 = packet(b"alice", b"pc", CommandKind::SendMessage, body);
        utf8.command_word = 0x0080_0020;
        utf8.option_flags = IPMSG_UTF8OPT;
        assert!(matches!(
            classify_packet(&utf8),
            Ok(ProtocolEvent::MessageReceived { encoding: MessageEncoding::Utf8, body: actual, .. })
                if actual == body
        ));

        let legacy = packet(b"alice", b"pc", CommandKind::SendMessage, b"hello");
        assert!(matches!(
            classify_packet(&legacy),
            Ok(ProtocolEvent::MessageReceived {
                encoding: MessageEncoding::Cp932,
                ..
            })
        ));
    }

    #[test]
    fn accepts_utf8_capability_send_check_and_sealed_message_flags() {
        let mut parsed = packet(b"alice", b"pc", CommandKind::SendMessage, b"hello");
        parsed.command_word =
            IPMSG_CAPUTF8OPT | IPMSG_UTF8OPT | IPMSG_SENDCHECKOPT | IPMSG_SECRETOPT | 32;
        parsed.option_flags =
            IPMSG_CAPUTF8OPT | IPMSG_UTF8OPT | IPMSG_SENDCHECKOPT | IPMSG_SECRETOPT;
        assert!(matches!(
            classify_packet(&parsed),
            Ok(ProtocolEvent::MessageReceived {
                packet_id: 7,
                send_check_requested: true,
                sealed: true,
                encoding: MessageEncoding::Utf8,
                ..
            })
        ));
    }

    #[test]
    fn accepts_read_check_and_classifies_read_notifications() {
        let mut message = packet(b"alice", b"pc", CommandKind::SendMessage, b"hello");
        message.command_word = IPMSG_UTF8OPT | IPMSG_READCHECKOPT | 32;
        message.option_flags = IPMSG_UTF8OPT | IPMSG_READCHECKOPT;
        assert!(matches!(
            classify_packet(&message),
            Ok(ProtocolEvent::MessageReceived {
                packet_id: 7,
                read_check_requested: true,
                ..
            })
        ));

        let mut read = packet(b"alice", b"pc", CommandKind::ReadMessage, b"7");
        read.command_word = IPMSG_READCHECKOPT | IPMSG_READMSG as u32;
        read.option_flags = IPMSG_READCHECKOPT;
        assert!(matches!(
            classify_packet(&read),
            Ok(ProtocolEvent::MessageRead {
                packet_id: 7,
                answer_requested: true,
                ..
            })
        ));

        let mut answer = packet(b"alice", b"pc", CommandKind::AnswerReadMessage, b"7");
        answer.command_word = IPMSG_ANSREADMSG as u32;
        assert!(matches!(
            classify_packet(&answer),
            Ok(ProtocolEvent::MessageRead {
                packet_id: 7,
                answer_requested: false,
                ..
            })
        ));
    }

    #[test]
    fn rejects_malformed_read_notification_ids() {
        let mut read = packet(b"alice", b"pc", CommandKind::ReadMessage, b"not-a-number");
        read.command_word = IPMSG_READCHECKOPT | IPMSG_READMSG as u32;
        read.option_flags = IPMSG_READCHECKOPT;
        assert_eq!(
            classify_packet(&read),
            Err(ProtocolError::MalformedReadNotification {
                command_id: IPMSG_READMSG,
                flags: IPMSG_READCHECKOPT,
                additional_len: 12,
                prefix: *b"not-a-nu",
                prefix_len: 8,
            })
        );
    }

    #[test]
    fn preserves_known_and_unknown_discovery_flags_without_rejecting_peer() {
        let mut parsed = packet(
            b"alice",
            b"workstation",
            CommandKind::BroadcastEntry,
            b"opaque-extension",
        );
        let known_capability = IPMSG_CAPUTF8OPT;
        let unknown_capability = 0x1200_0000;
        parsed.command_word = known_capability | unknown_capability | 1;
        parsed.option_flags = known_capability | unknown_capability;

        assert_eq!(
            parsed.command_word,
            known_capability | unknown_capability | 1
        );
        match classify_packet(&parsed).unwrap() {
            ProtocolEvent::PeerJoined {
                advertised_capabilities,
                unknown_capability_bits,
                supports_utf8,
                ..
            } => {
                assert_eq!(advertised_capabilities, known_capability);
                assert_eq!(unknown_capability_bits, unknown_capability);
                assert!(supports_utf8);
            }
            other => panic!("unexpected event: {other:?}"),
        }
    }

    #[test]
    fn discovery_additional_data_is_not_interpreted_by_classifier() {
        let parsed = packet(
            b"alice",
            b"workstation",
            CommandKind::BroadcastEntry,
            b"unresolved:extension:data",
        );
        assert!(matches!(
            classify_packet(&parsed),
            Ok(ProtocolEvent::PeerJoined { .. })
        ));
    }

    #[test]
    fn classifies_broadcast_absence_and_utf8_metadata_overrides_legacy_fields() {
        let data = b"legacy-nick\0legacy-group\0\nUN:alice-utf8\nHN:host-utf8\nNN:display-name\nGN:chemistry\n";
        let mut parsed = packet(
            b"legacy-user",
            b"legacy-host",
            CommandKind::BroadcastAbsence,
            data,
        );
        parsed.command_word = 0x0100_0104;
        parsed.option_flags = IPMSG_CAPUTF8OPT | IPMSG_ABSENCEOPT;

        let event = classify_packet(&parsed).unwrap();
        match event {
            ProtocolEvent::PeerJoined {
                identity,
                kind,
                supports_utf8,
                advertised_capabilities: _,
                unknown_capability_bits: _,
                is_absent,
                nickname,
                group,
            } => {
                assert_eq!(kind, PeerJoinKind::BroadcastAbsence);
                assert!(supports_utf8);
                assert!(is_absent);
                assert_eq!(identity.username(), b"alice-utf8");
                assert_eq!(identity.hostname(), b"host-utf8");
                assert_eq!(nickname, Some(b"display-name".as_slice()));
                assert_eq!(group, Some(b"chemistry".as_slice()));
            }
            other => panic!("unexpected event: {other:?}"),
        }
    }

    #[test]
    fn classifies_broadcast_absence_without_absence_flag_as_return_to_presence() {
        let mut parsed = packet(b"alice", b"pc", CommandKind::BroadcastAbsence, b"nickname");
        parsed.command_word = 0x0100_0004;
        parsed.option_flags = IPMSG_CAPUTF8OPT;
        assert!(matches!(
            classify_packet(&parsed),
            Ok(ProtocolEvent::PeerJoined {
                kind: PeerJoinKind::BroadcastAbsence,
                is_absent: false,
                supports_utf8: true,
                ..
            })
        ));
    }

    #[test]
    fn rejects_malformed_utf8_discovery_metadata_without_emitting_event() {
        let mut parsed = packet(
            b"alice",
            b"pc",
            CommandKind::BroadcastAbsence,
            b"nick\0group\0\nUN:\xff\n",
        );
        parsed.command_word = 0x0000_0104;
        parsed.option_flags = IPMSG_ABSENCEOPT;
        assert!(matches!(
            classify_packet(&parsed),
            Ok(ProtocolEvent::PeerJoined { .. })
        ));
    }

    #[test]
    fn discovery_falls_back_to_legacy_identity_when_extension_is_malformed() {
        let mut parsed = packet(
            b"legacy-user",
            b"legacy-host",
            CommandKind::BroadcastEntry,
            b"legacy-nick\0legacy-group\0\nUN:\xff\nHN:legacy-host",
        );
        parsed.command_word = IPMSG_CAPUTF8OPT | 1;
        parsed.option_flags = IPMSG_CAPUTF8OPT;
        match classify_packet(&parsed).unwrap() {
            ProtocolEvent::PeerJoined { identity, .. } => {
                assert_eq!(identity.username(), b"legacy-user");
                assert_eq!(identity.hostname(), b"legacy-host");
            }
            other => panic!("unexpected event: {other:?}"),
        }
    }
}
