//! Unverified UDP boundary for the IPMsgSec protocol core.
//!
//! The adapter owns socket I/O and source-address handling. It receives into
//! MAX_PACKET_SIZE + 1 bytes so oversized UDP datagrams are detectable even
//! though std::net::UdpSocket::recv_from does not report a truncation flag.
//! Parsing and event classification are delegated to protocol-core.

use std::borrow::Cow;
use std::io;
use std::net::{SocketAddr, UdpSocket};

use encoding_rs::{SHIFT_JIS, UTF_8};

use ipmsgsec_protocol_core::{
    BoundedDatagram, IPMSG_ABSENCEOPT, IPMSG_ANSREADMSG, IPMSG_CAPUTF8OPT, IPMSG_FILEATTACHOPT,
    IPMSG_READCHECKOPT, IPMSG_READMSG, IPMSG_UTF8OPT, MAX_IDENTITY_BYTES, MAX_MESSAGE_BODY_BYTES,
    MAX_PACKET_SIZE, MessageEncoding, ParseError, ProtocolAction, ProtocolError, ProtocolEvent,
    ReplyTarget, TransportBoundaryError, parse_and_classify, validate_received_length,
};

/// Conventional IP Messenger UDP port. Binding remains an explicit caller choice.
pub const IPMSG_UDP_PORT: u16 = 2425;

/// One extra byte makes truncation beyond the application limit observable.
pub const RECEIVE_BUFFER_SIZE: usize = MAX_PACKET_SIZE + 1;

/// A received, size-checked datagram and the source-address association for it.
#[derive(Debug)]
pub struct ReceivedDatagram<'a> {
    datagram: BoundedDatagram<'a>,
    source: SocketAddr,
    reply_target: ReplyTarget,
}

impl<'a> ReceivedDatagram<'a> {
    pub fn datagram(&self) -> BoundedDatagram<'a> {
        self.datagram
    }

    pub fn bytes(&self) -> &'a [u8] {
        self.datagram.as_bytes()
    }

    pub fn source(&self) -> SocketAddr {
        self.source
    }

    pub fn reply_target(&self) -> ReplyTarget {
        self.reply_target
    }

    /// Parse and classify using the protocol-core implementation.
    pub fn classify(&self) -> Result<ProtocolEvent<'a>, InboundError> {
        match parse_and_classify(self.datagram.as_bytes()) {
            Ok(event) => Ok(event),
            Err(ipmsgsec_protocol_core::CompositionError::Parse(error)) => {
                Err(InboundError::Parse(error))
            }
            Err(ipmsgsec_protocol_core::CompositionError::Protocol(error)) => {
                Err(InboundError::Protocol(error))
            }
            Err(ipmsgsec_protocol_core::CompositionError::Discovery(_)) => {
                unreachable!("classification does not apply discovery state")
            }
        }
    }
}

/// Receive-side failures, kept distinct from parser/protocol failures.
#[derive(Debug)]
pub enum ReceiveError {
    Io(io::Error),
    PacketTooLarge {
        source: SocketAddr,
        observed_at_least: usize,
        maximum: usize,
    },
    ReplyTokenExhausted,
}

impl std::fmt::Display for ReceiveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "UDP receive failed: {error}"),
            Self::PacketTooLarge {
                observed_at_least,
                maximum,
                ..
            } => write!(
                f,
                "UDP datagram is at least {observed_at_least} bytes (maximum {maximum})"
            ),
            Self::ReplyTokenExhausted => write!(f, "reply-target token space exhausted"),
        }
    }
}

impl std::error::Error for ReceiveError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

/// Parse/classification failures are not socket failures.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InboundError {
    Parse(ParseError),
    Protocol(ProtocolError),
}

/// Errors while constructing or sending an abstract response action.
#[derive(Debug)]
pub enum SendError {
    TargetMismatch,
    Encode(EncodeError),
    Io(io::Error),
    ShortDatagramWrite { expected: usize, actual: usize },
}

impl std::fmt::Display for SendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TargetMismatch => write!(f, "action target does not belong to this datagram"),
            Self::Encode(error) => write!(f, "cannot encode answer-entry packet: {error}"),
            Self::Io(error) => write!(f, "UDP send failed: {error}"),
            Self::ShortDatagramWrite { expected, actual } => {
                write!(
                    f,
                    "short UDP send: expected {expected} bytes, sent {actual}"
                )
            }
        }
    }
}

impl std::error::Error for SendError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Encode(error) => Some(error),
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

/// Local identity cannot be represented safely in the textual header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EncodeError {
    EmptyIdentity,
    IdentityTooLong,
    ContainsDelimiter,
    EmptyMessage,
    MessageTooLong,
    NonAsciiMessage,
    InvalidUtf8,
    UnrepresentableCp932,
    ContainsNul,
    UnsupportedControl,
    PacketTooLarge,
}

impl std::fmt::Display for EncodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyIdentity => write!(f, "username and hostname must be non-empty"),
            Self::IdentityTooLong => write!(
                f,
                "username and hostname must each be at most {MAX_IDENTITY_BYTES} bytes"
            ),
            Self::ContainsDelimiter => write!(f, "identity fields cannot contain ':'"),
            Self::EmptyMessage => write!(f, "message body must not be empty"),
            Self::MessageTooLong => write!(
                f,
                "message body must be at most {MAX_MESSAGE_BODY_BYTES} bytes"
            ),
            Self::NonAsciiMessage => write!(f, "message body must be ASCII for the legacy encoder"),
            Self::InvalidUtf8 => write!(f, "message body is not valid UTF-8"),
            Self::UnrepresentableCp932 => write!(f, "message cannot be represented in CP932"),
            Self::ContainsNul => write!(f, "message body cannot contain NUL in the plain-text MVP"),
            Self::UnsupportedControl => write!(
                f,
                "message body may contain only printable ASCII, TAB, and LF"
            ),
            Self::PacketTooLarge => write!(f, "encoded packet exceeds {MAX_PACKET_SIZE} bytes"),
        }
    }
}

impl std::error::Error for EncodeError {}

/// Construct an IPMSG_ANSENTRY packet using the caller-supplied packet number.
///
/// Identity bytes are copied verbatim; this function does not assume UTF-8 or
/// choose a legacy encoding. The ':' delimiter is rejected because it would
/// change the parser's five-field header structure. Packet-number allocation
/// and collision policy remain the caller's responsibility.
fn encode_identity_command(
    packet_number: u64,
    username: &[u8],
    hostname: &[u8],
    command_word: u32,
) -> Result<Vec<u8>, EncodeError> {
    if username.is_empty() || hostname.is_empty() {
        return Err(EncodeError::EmptyIdentity);
    }
    if username.len() > MAX_IDENTITY_BYTES || hostname.len() > MAX_IDENTITY_BYTES {
        return Err(EncodeError::IdentityTooLong);
    }
    if username.contains(&b':') || hostname.contains(&b':') {
        return Err(EncodeError::ContainsDelimiter);
    }

    let mut packet = Vec::with_capacity(64 + username.len() + hostname.len());
    packet.extend_from_slice(b"1:");
    packet.extend_from_slice(packet_number.to_string().as_bytes());
    packet.push(b':');
    packet.extend_from_slice(username);
    packet.push(b':');
    packet.extend_from_slice(hostname);
    packet.push(b':');
    packet.extend_from_slice(command_word.to_string().as_bytes());
    packet.push(b':');

    if packet.len() > MAX_PACKET_SIZE {
        return Err(EncodeError::PacketTooLarge);
    }
    Ok(packet)
}

/// Encode an IPMSG_BR_ABSENCE presence announcement (command 4).
///
/// The additional data is bounded by the complete datagram limit; the caller
/// owns command-specific nickname/group policy. A missing absence flag means
/// a return to presence.
pub fn encode_broadcast_absence(
    packet_number: u64,
    username: &[u8],
    hostname: &[u8],
    is_absent: bool,
    additional_data: &[u8],
) -> Result<Vec<u8>, EncodeError> {
    let mut packet = encode_identity_command(
        packet_number,
        username,
        hostname,
        4 | IPMSG_CAPUTF8OPT | if is_absent { IPMSG_ABSENCEOPT } else { 0 },
    )?;
    if additional_data.contains(&0) {
        return Err(EncodeError::ContainsNul);
    }
    if packet.len().checked_add(additional_data.len()).is_none()
        || packet.len() + additional_data.len() > MAX_PACKET_SIZE
    {
        return Err(EncodeError::PacketTooLarge);
    }
    packet.extend_from_slice(additional_data);
    Ok(packet)
}

/// Encode an IPMSG_ANSENTRY response (command 3).
pub fn encode_answer_entry(
    packet_number: u64,
    username: &[u8],
    hostname: &[u8],
) -> Result<Vec<u8>, EncodeError> {
    encode_identity_command(packet_number, username, hostname, 3 | IPMSG_CAPUTF8OPT)
}

/// Encode an IPMSG_BR_ENTRY announcement (command 1).
pub fn encode_broadcast_entry(
    packet_number: u64,
    username: &[u8],
    hostname: &[u8],
) -> Result<Vec<u8>, EncodeError> {
    encode_identity_command(packet_number, username, hostname, 1 | IPMSG_CAPUTF8OPT)
}

/// Encode an IPMSG_BR_EXIT announcement (command 2).
pub fn encode_broadcast_exit(
    packet_number: u64,
    username: &[u8],
    hostname: &[u8],
) -> Result<Vec<u8>, EncodeError> {
    encode_identity_command(packet_number, username, hostname, 2)
}

/// Encode an IPMSG_SENDABSENCEINFO response (command 0x51).
pub fn encode_send_absence_info(
    packet_number: u64,
    username: &[u8],
    hostname: &[u8],
    body: &[u8],
) -> Result<Vec<u8>, EncodeError> {
    if body.is_empty() || body.len() > MAX_MESSAGE_BODY_BYTES {
        return Err(if body.is_empty() {
            EncodeError::EmptyMessage
        } else {
            EncodeError::MessageTooLong
        });
    }
    if body.contains(&0) {
        return Err(EncodeError::ContainsNul);
    }
    let mut packet = encode_identity_command(packet_number, username, hostname, 0x51)?;
    if packet.len().checked_add(body.len()).is_none() || packet.len() + body.len() > MAX_PACKET_SIZE
    {
        return Err(EncodeError::PacketTooLarge);
    }
    packet.extend_from_slice(body);
    Ok(packet)
}

/// Encode an IPMSG_RECVMSG receipt (command 0x21) for an original packet.
pub fn encode_receive_check(
    packet_number: u64,
    username: &[u8],
    hostname: &[u8],
    original_packet_id: u64,
) -> Result<Vec<u8>, EncodeError> {
    let mut packet = encode_identity_command(packet_number, username, hostname, 0x21)?;
    let body = original_packet_id.to_string();
    if packet.len().checked_add(body.len()).is_none() || packet.len() + body.len() > MAX_PACKET_SIZE
    {
        return Err(EncodeError::PacketTooLarge);
    }
    packet.extend_from_slice(body.as_bytes());
    Ok(packet)
}

/// Encode an IPMSG_READMSG notification for an opened message.
pub fn encode_read_message(
    packet_number: u64,
    username: &[u8],
    hostname: &[u8],
    original_packet_id: u64,
) -> Result<Vec<u8>, EncodeError> {
    let mut packet = encode_identity_command(
        packet_number,
        username,
        hostname,
        IPMSG_READMSG as u32 | IPMSG_READCHECKOPT,
    )?;
    let body = original_packet_id.to_string();
    if packet.len().checked_add(body.len()).is_none() || packet.len() + body.len() > MAX_PACKET_SIZE
    {
        return Err(EncodeError::PacketTooLarge);
    }
    packet.extend_from_slice(body.as_bytes());
    Ok(packet)
}

/// Encode an IPMSG_ANSREADMSG response for a read notification.
pub fn encode_answer_read_message(
    packet_number: u64,
    username: &[u8],
    hostname: &[u8],
    original_packet_id: u64,
) -> Result<Vec<u8>, EncodeError> {
    let mut packet =
        encode_identity_command(packet_number, username, hostname, IPMSG_ANSREADMSG as u32)?;
    let body = original_packet_id.to_string();
    if packet.len().checked_add(body.len()).is_none() || packet.len() + body.len() > MAX_PACKET_SIZE
    {
        return Err(EncodeError::PacketTooLarge);
    }
    packet.extend_from_slice(body.as_bytes());
    Ok(packet)
}

/// Encode application text using the selected wire encoding.
///
/// CP932 is used for peers that have not advertised IPMSG_CAPUTF8OPT.
/// UTF-8 is used only for peers whose capability advertisement was observed.
pub fn encode_text_body(text: &str, encoding: MessageEncoding) -> Result<Vec<u8>, EncodeError> {
    if text
        .chars()
        .any(|ch| ch == '\0' || (ch.is_control() && ch != '\n' && ch != '\t'))
    {
        return Err(EncodeError::UnsupportedControl);
    }

    let encoded: Cow<'_, [u8]> = match encoding {
        MessageEncoding::Utf8 => Cow::Borrowed(text.as_bytes()),
        MessageEncoding::Cp932 => {
            let (bytes, _, had_errors) = SHIFT_JIS.encode(text);
            if had_errors {
                return Err(EncodeError::UnrepresentableCp932);
            }
            bytes
        }
    };
    if encoded.is_empty() {
        return Err(EncodeError::EmptyMessage);
    }
    if encoded.len() > MAX_MESSAGE_BODY_BYTES {
        return Err(EncodeError::MessageTooLong);
    }
    Ok(encoded.into_owned())
}

/// Strictly decode a message body according to its wire option.
pub fn decode_text_body(body: &[u8], encoding: MessageEncoding) -> Result<String, DecodeError> {
    let decoder = match encoding {
        MessageEncoding::Utf8 => UTF_8,
        MessageEncoding::Cp932 => SHIFT_JIS,
    };
    let (decoded, had_errors) = decoder.decode_without_bom_handling(body);
    if had_errors {
        return Err(match encoding {
            MessageEncoding::Utf8 => DecodeError::InvalidUtf8,
            MessageEncoding::Cp932 => DecodeError::InvalidCp932,
        });
    }
    Ok(decoded.into_owned())
}

/// Text decoding failures are reported rather than silently replaced.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecodeError {
    InvalidUtf8,
    InvalidCp932,
}

/// Encode a SENDMSG packet with the negotiated encoding.
pub fn encode_send_message_with_encoding(
    packet_number: u64,
    username: &[u8],
    hostname: &[u8],
    body: &[u8],
    encoding: MessageEncoding,
) -> Result<Vec<u8>, EncodeError> {
    encode_send_message_with_encoding_and_options(
        packet_number,
        username,
        hostname,
        body,
        encoding,
        0,
    )
}

/// Encode a SENDMSG packet with an additional supported message option.
pub fn encode_send_message_with_encoding_and_options(
    packet_number: u64,
    username: &[u8],
    hostname: &[u8],
    body: &[u8],
    encoding: MessageEncoding,
    extra_options: u32,
) -> Result<Vec<u8>, EncodeError> {
    if extra_options & !IPMSG_READCHECKOPT != 0 {
        return Err(EncodeError::UnsupportedControl);
    }
    if body.is_empty() {
        return Err(EncodeError::EmptyMessage);
    }
    if body.len() > MAX_MESSAGE_BODY_BYTES {
        return Err(EncodeError::MessageTooLong);
    }
    if body.contains(&0) {
        return Err(EncodeError::ContainsNul);
    }
    match encoding {
        MessageEncoding::Utf8 => {
            let text = std::str::from_utf8(body).map_err(|_| EncodeError::InvalidUtf8)?;
            if text
                .chars()
                .any(|ch| ch.is_control() && ch != '\n' && ch != '\t')
            {
                return Err(EncodeError::UnsupportedControl);
            }
        }
        MessageEncoding::Cp932 => {
            let (text, had_errors) = SHIFT_JIS.decode_without_bom_handling(body);
            if had_errors {
                return Err(EncodeError::UnrepresentableCp932);
            }
            if text
                .chars()
                .any(|ch| ch.is_control() && ch != '\n' && ch != '\t')
            {
                return Err(EncodeError::UnsupportedControl);
            }
        }
    }

    let option = match encoding {
        MessageEncoding::Utf8 => IPMSG_UTF8OPT,
        MessageEncoding::Cp932 => 0,
    };
    let mut packet = encode_identity_command(
        packet_number,
        username,
        hostname,
        32 | option | extra_options,
    )?;
    if packet.len().saturating_add(body.len()) > MAX_PACKET_SIZE {
        return Err(EncodeError::PacketTooLarge);
    }
    packet.extend_from_slice(body);
    Ok(packet)
}

/// Backwards-compatible ASCII/legacy encoder retained for callers that have
/// not yet adopted peer capability lookup.
pub fn encode_send_message(
    packet_number: u64,
    username: &[u8],
    hostname: &[u8],
    body: &[u8],
) -> Result<Vec<u8>, EncodeError> {
    if !body.is_ascii() {
        return Err(EncodeError::NonAsciiMessage);
    }
    encode_send_message_with_encoding(
        packet_number,
        username,
        hostname,
        body,
        MessageEncoding::Cp932,
    )
}

/// Parameters for encoding a bounded single-regular-file attachment offer.
///
/// The filename remains wire-escaped (`::` for `:`); filesystem and path
/// policy stay outside this transport crate.
pub struct FileOfferPacket<'a> {
    pub packet_number: u64,
    pub username: &'a [u8],
    pub hostname: &'a [u8],
    pub message: &'a [u8],
    pub filename: &'a [u8],
    pub file_id: u64,
    pub size: u64,
    pub modified_time: u64,
    pub file_attributes: u32,
    pub encoding: MessageEncoding,
}

pub fn encode_file_offer(offer: FileOfferPacket<'_>) -> Result<Vec<u8>, EncodeError> {
    let FileOfferPacket {
        packet_number,
        username,
        hostname,
        message,
        filename,
        file_id,
        size,
        modified_time,
        file_attributes,
        encoding,
    } = offer;
    let mut packet = encode_identity_command(
        packet_number,
        username,
        hostname,
        32 | IPMSG_FILEATTACHOPT
            | match encoding {
                MessageEncoding::Utf8 => IPMSG_UTF8OPT,
                MessageEncoding::Cp932 => 0,
            },
    )?;
    // IP Messenger permits an attachment notification with no visible text;
    // the attachment metadata follows the message NUL separator directly.
    if message.len() > MAX_MESSAGE_BODY_BYTES {
        return Err(EncodeError::MessageTooLong);
    }
    if message.contains(&0) {
        return Err(EncodeError::ContainsNul);
    }
    match encoding {
        MessageEncoding::Utf8 => {
            let text = std::str::from_utf8(message).map_err(|_| EncodeError::InvalidUtf8)?;
            if text
                .chars()
                .any(|ch| ch.is_control() && ch != '\n' && ch != '\t')
            {
                return Err(EncodeError::UnsupportedControl);
            }
        }
        MessageEncoding::Cp932 => {
            let (text, had_errors) = SHIFT_JIS.decode_without_bom_handling(message);
            if had_errors {
                return Err(EncodeError::UnrepresentableCp932);
            }
            if text
                .chars()
                .any(|ch| ch.is_control() && ch != '\n' && ch != '\t')
            {
                return Err(EncodeError::UnsupportedControl);
            }
        }
    }
    if filename.is_empty()
        || filename.len() > 255
        || filename.contains(&0)
        || filename.contains(&b'\x07')
    {
        return Err(EncodeError::UnsupportedControl);
    }
    if file_attributes & 0xff != 1 {
        return Err(EncodeError::UnsupportedControl);
    }
    let escaped_name =
        filename
            .iter()
            .fold(Vec::with_capacity(filename.len()), |mut value, byte| {
                if *byte == b':' {
                    value.push(b':');
                }
                value.push(*byte);
                value
            });
    let mut metadata = Vec::new();
    // The reference Windows client parses the file ID in the legacy
    // attachment list as decimal, then emits that same value as hexadecimal
    // in GETFILEDATA. Keep the internal ID numeric, but use decimal here for
    // interoperability with that client.
    metadata.extend_from_slice(format!("{file_id}:").as_bytes());
    metadata.extend_from_slice(&escaped_name);
    metadata.extend_from_slice(
        format!(":{:x}:{:x}:{:x}:", size, modified_time, file_attributes).as_bytes(),
    );
    let total = packet
        .len()
        .saturating_add(message.len())
        .saturating_add(1)
        .saturating_add(metadata.len());
    if total > MAX_PACKET_SIZE {
        return Err(EncodeError::PacketTooLarge);
    }
    packet.extend_from_slice(message);
    packet.push(0);
    packet.extend_from_slice(&metadata);
    Ok(packet)
}

/// A deliberately small UDP socket adapter.
///
/// Binding address, interface selection, broadcast destination, and socket
/// lifetime are explicit caller responsibilities. No global/default interface
/// is selected implicitly.
#[derive(Debug)]
pub struct UdpTransport {
    socket: UdpSocket,
    next_reply_token: u64,
}

impl UdpTransport {
    pub fn bind(address: SocketAddr) -> io::Result<Self> {
        let socket = UdpSocket::bind(address)?;
        Ok(Self {
            socket,
            next_reply_token: 1,
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub fn set_broadcast(&self, enabled: bool) -> io::Result<()> {
        self.socket.set_broadcast(enabled)
    }

    pub fn set_read_timeout(&self, timeout: Option<std::time::Duration>) -> io::Result<()> {
        self.socket.set_read_timeout(timeout)
    }

    /// Receive one datagram, preserving its source address.
    ///
    /// The buffer must have exactly RECEIVE_BUFFER_SIZE bytes. If a datagram
    /// fills the extra sentinel byte, it is rejected as oversized; this works
    /// even on APIs that silently truncate a datagram to the supplied buffer.
    pub fn recv_from<'a>(
        &mut self,
        buffer: &'a mut [u8; RECEIVE_BUFFER_SIZE],
    ) -> Result<ReceivedDatagram<'a>, ReceiveError> {
        let (length, source) = self.socket.recv_from(buffer).map_err(ReceiveError::Io)?;
        if let Err(TransportBoundaryError::DatagramTooLarge) = validate_received_length(length) {
            return Err(ReceiveError::PacketTooLarge {
                source,
                observed_at_least: length,
                maximum: MAX_PACKET_SIZE,
            });
        }

        let reply_target = ReplyTarget::new(self.next_reply_token);
        self.next_reply_token = self
            .next_reply_token
            .checked_add(1)
            .ok_or(ReceiveError::ReplyTokenExhausted)?;

        let datagram = match BoundedDatagram::new(&buffer[..length]) {
            Ok(datagram) => datagram,
            Err(_) => {
                return Err(ReceiveError::PacketTooLarge {
                    source,
                    observed_at_least: length,
                    maximum: MAX_PACKET_SIZE,
                });
            }
        };

        Ok(ReceivedDatagram {
            datagram,
            source,
            reply_target,
        })
    }

    /// Translate the verified SendAnswerEntry action into a directed UDP send.
    ///
    /// The action target must match the token carried by received; the
    /// corresponding SocketAddr is retained by that same receive result.
    pub fn send_action(
        &self,
        received: &ReceivedDatagram<'_>,
        action: ProtocolAction,
        packet_number: u64,
        local_username: &[u8],
        local_hostname: &[u8],
    ) -> Result<usize, SendError> {
        match action {
            ProtocolAction::SendAnswerEntry { target } => {
                if target != received.reply_target {
                    return Err(SendError::TargetMismatch);
                }
                let payload = encode_answer_entry(packet_number, local_username, local_hostname)
                    .map_err(SendError::Encode)?;
                let sent = self
                    .socket
                    .send_to(&payload, received.source)
                    .map_err(SendError::Io)?;
                if sent != payload.len() {
                    return Err(SendError::ShortDatagramWrite {
                        expected: payload.len(),
                        actual: sent,
                    });
                }
                Ok(sent)
            }
            ProtocolAction::SendReceiveCheck { target, packet_id } => {
                if target != received.reply_target {
                    return Err(SendError::TargetMismatch);
                }
                let payload =
                    encode_receive_check(packet_number, local_username, local_hostname, packet_id)
                        .map_err(SendError::Encode)?;
                let sent = self
                    .socket
                    .send_to(&payload, received.source)
                    .map_err(SendError::Io)?;
                if sent != payload.len() {
                    return Err(SendError::ShortDatagramWrite {
                        expected: payload.len(),
                        actual: sent,
                    });
                }
                Ok(sent)
            }
            ProtocolAction::SendAnswerReadMessage { target, packet_id } => {
                if target != received.reply_target {
                    return Err(SendError::TargetMismatch);
                }
                let payload = encode_answer_read_message(
                    packet_number,
                    local_username,
                    local_hostname,
                    packet_id,
                )
                .map_err(SendError::Encode)?;
                let sent = self
                    .socket
                    .send_to(&payload, received.source)
                    .map_err(SendError::Io)?;
                if sent != payload.len() {
                    return Err(SendError::ShortDatagramWrite {
                        expected: payload.len(),
                        actual: sent,
                    });
                }
                Ok(sent)
            }
        }
    }

    /// Send an explicitly addressed datagram (for a later broadcast policy).
    pub fn send_to(&self, target: SocketAddr, bytes: &[u8]) -> io::Result<usize> {
        self.socket.send_to(bytes, target)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ipmsgsec_protocol_core::{CommandKind, PeerJoinKind, classify_packet, parse_packet};

    #[test]
    fn encodes_answer_entry_and_round_trips_through_core_parser() {
        let bytes = encode_answer_entry(123, b"alice", b"workstation").unwrap();
        let packet = parse_packet(&bytes).unwrap();
        assert_eq!(packet.version, 1);
        assert_eq!(packet.packet_number, 123);
        assert_eq!(packet.username, b"alice");
        assert_eq!(packet.hostname, b"workstation");
        assert_eq!(packet.command_word, 3 | IPMSG_CAPUTF8OPT);
        assert_eq!(packet.option_flags, IPMSG_CAPUTF8OPT);
        assert_eq!(packet.command, CommandKind::AnswerEntry);
        assert!(packet.additional_data.is_empty());
        let event = classify_packet(&packet).unwrap();
        assert!(matches!(
            event,
            ProtocolEvent::PeerJoined {
                kind: PeerJoinKind::AnswerEntry,
                ..
            }
        ));
    }

    #[test]
    fn encodes_entry_and_exit_commands_with_empty_extension() {
        let entry = encode_broadcast_entry(10, b"alice", b"host").unwrap();
        let exit = encode_broadcast_exit(11, b"alice", b"host").unwrap();
        let parsed_entry = parse_packet(&entry).unwrap();
        let parsed_exit = parse_packet(&exit).unwrap();
        assert_eq!(parsed_entry.command, CommandKind::BroadcastEntry);
        assert_eq!(parsed_entry.command_word, 1 | IPMSG_CAPUTF8OPT);
        assert_eq!(parsed_entry.option_flags, IPMSG_CAPUTF8OPT);
        assert_eq!(parsed_exit.command, CommandKind::BroadcastExit);
        assert_eq!(parsed_exit.command_word, 2);
        assert_eq!(parsed_exit.option_flags, 0);
        assert!(parsed_entry.additional_data.is_empty());
        assert!(parsed_exit.additional_data.is_empty());
        assert!(matches!(
            classify_packet(&parsed_entry),
            Ok(ProtocolEvent::PeerJoined {
                kind: PeerJoinKind::BroadcastEntry,
                ..
            })
        ));
        assert!(matches!(
            classify_packet(&parsed_exit),
            Ok(ProtocolEvent::PeerDeparted(_))
        ));
    }

    #[test]
    fn encodes_absence_and_return_to_presence() {
        let absent = encode_broadcast_absence(12, b"alice", b"host", true, b"away").unwrap();
        let present = encode_broadcast_absence(13, b"alice", b"host", false, b"home").unwrap();
        let absent_packet = parse_packet(&absent).unwrap();
        let present_packet = parse_packet(&present).unwrap();
        assert_eq!(absent_packet.command, CommandKind::BroadcastAbsence);
        assert_eq!(
            absent_packet.option_flags,
            IPMSG_CAPUTF8OPT | IPMSG_ABSENCEOPT
        );
        assert_eq!(absent_packet.additional_data, b"away");
        assert_eq!(present_packet.option_flags, IPMSG_CAPUTF8OPT);
        assert_eq!(present_packet.additional_data, b"home");
    }

    #[test]
    fn rejects_nul_in_absence_additional_data() {
        assert_eq!(
            encode_broadcast_absence(1, b"alice", b"host", true, b"away\0group"),
            Err(EncodeError::ContainsNul)
        );
    }

    #[test]
    fn encodes_absence_info_response() {
        let bytes = encode_send_absence_info(14, b"alice", b"host", b"Not now").unwrap();
        let packet = parse_packet(&bytes).unwrap();
        assert_eq!(packet.command, CommandKind::SendAbsenceInfo);
        assert_eq!(packet.option_flags, 0);
        assert_eq!(packet.additional_data, b"Not now");
    }

    #[test]
    fn encodes_ascii_send_message_and_round_trips_through_core() {
        let bytes =
            encode_send_message(123, b"alice", b"workstation", b"hello: world\nnext").unwrap();
        let packet = parse_packet(&bytes).unwrap();
        assert_eq!(packet.packet_number, 123);
        assert_eq!(packet.username, b"alice");
        assert_eq!(packet.hostname, b"workstation");
        assert_eq!(packet.command, CommandKind::SendMessage);
        assert_eq!(packet.command_word, 32);
        assert_eq!(packet.option_flags, 0);
        assert_eq!(packet.additional_data, b"hello: world\nnext");
        assert!(matches!(
            classify_packet(&packet),
            Ok(ProtocolEvent::MessageReceived { body, .. })
                if body == b"hello: world\nnext"
        ));
    }

    #[test]
    fn encodes_and_decodes_utf8_message_with_negotiated_flag() {
        let text = "こんにちは 🌏";
        let body = encode_text_body(text, MessageEncoding::Utf8).unwrap();
        let bytes = encode_send_message_with_encoding(
            124,
            b"alice",
            b"workstation",
            &body,
            MessageEncoding::Utf8,
        )
        .unwrap();
        let packet = parse_packet(&bytes).unwrap();
        assert_eq!(packet.command_word, 32 | IPMSG_UTF8OPT);
        assert_eq!(packet.option_flags, IPMSG_UTF8OPT);
        assert_eq!(packet.additional_data, text.as_bytes());
        let event = classify_packet(&packet).unwrap();
        assert!(matches!(
            event,
            ProtocolEvent::MessageReceived {
                body,
                encoding: MessageEncoding::Utf8,
                ..
            } if body == text.as_bytes()
        ));
        assert_eq!(
            decode_text_body(packet.additional_data, MessageEncoding::Utf8).unwrap(),
            text
        );
    }

    #[test]
    fn encodes_read_message_and_answer() {
        let read = encode_read_message(200, b"alice", b"pc", 123).unwrap();
        let parsed = parse_packet(&read).unwrap();
        assert_eq!(parsed.command, CommandKind::ReadMessage);
        assert_eq!(parsed.option_flags, IPMSG_READCHECKOPT);
        assert_eq!(parsed.additional_data, b"123");

        let answer = encode_answer_read_message(201, b"alice", b"pc", 123).unwrap();
        let parsed = parse_packet(&answer).unwrap();
        assert_eq!(parsed.command, CommandKind::AnswerReadMessage);
        assert_eq!(parsed.option_flags, 0);
        assert_eq!(parsed.additional_data, b"123");
    }

    #[test]
    fn encodes_and_decodes_legacy_cp932_without_utf8_option() {
        let text = "こんにちは";
        let body = encode_text_body(text, MessageEncoding::Cp932).unwrap();
        let bytes = encode_send_message_with_encoding(
            125,
            b"alice",
            b"workstation",
            &body,
            MessageEncoding::Cp932,
        )
        .unwrap();
        let packet = parse_packet(&bytes).unwrap();
        assert_eq!(packet.command_word, 32);
        assert_eq!(packet.option_flags, 0);
        assert_eq!(
            decode_text_body(packet.additional_data, MessageEncoding::Cp932).unwrap(),
            text
        );
    }

    #[test]
    fn legacy_encoder_rejects_unrepresentable_text_and_decoder_is_strict() {
        assert_eq!(
            encode_text_body("emoji 😀", MessageEncoding::Cp932),
            Err(EncodeError::UnrepresentableCp932)
        );
        assert_eq!(
            decode_text_body(&[0xff], MessageEncoding::Utf8),
            Err(DecodeError::InvalidUtf8)
        );
        assert_eq!(
            decode_text_body(&[0x82], MessageEncoding::Cp932),
            Err(DecodeError::InvalidCp932)
        );
    }

    #[test]
    fn rejects_empty_oversized_or_non_ascii_message() {
        assert_eq!(
            encode_send_message(1, b"alice", b"pc", b""),
            Err(EncodeError::EmptyMessage)
        );
        let oversized = vec![b'a'; MAX_MESSAGE_BODY_BYTES + 1];
        assert_eq!(
            encode_send_message(1, b"alice", b"pc", &oversized),
            Err(EncodeError::MessageTooLong)
        );
        assert_eq!(
            encode_send_message(1, b"alice", b"pc", "こんにちは".as_bytes()),
            Err(EncodeError::NonAsciiMessage)
        );
    }

    #[test]
    fn encodes_legacy_attachment_file_id_as_decimal() {
        let bytes = encode_file_offer(FileOfferPacket {
            packet_number: 1,
            username: b"alice",
            hostname: b"pc",
            message: b"file",
            filename: b"test.txt",
            file_id: 0x12,
            size: 1,
            modified_time: 2,
            file_attributes: 1,
            encoding: MessageEncoding::Cp932,
        })
        .unwrap();
        assert!(bytes.ends_with(b"18:test.txt:1:2:1:"));
    }

    #[test]
    fn encodes_attachment_with_empty_visible_message() {
        let bytes = encode_file_offer(FileOfferPacket {
            packet_number: 1,
            username: b"alice",
            hostname: b"pc",
            message: b"",
            filename: b"test.txt",
            file_id: 0x12,
            size: 1,
            modified_time: 2,
            file_attributes: 1,
            encoding: MessageEncoding::Cp932,
        })
        .unwrap();
        assert!(bytes.windows(b"\0".len()).any(|window| window == b"\0"));
        assert!(
            bytes
                .windows(b"18:test.txt:1:2:1:".len())
                .any(|window| { window == b"18:test.txt:1:2:1:" })
        );
    }

    #[test]
    fn encodes_attachment_filename_bytes_in_the_selected_encoding() {
        let filename = encode_text_body("日本語.txt", MessageEncoding::Cp932).unwrap();
        let bytes = encode_file_offer(FileOfferPacket {
            packet_number: 1,
            username: b"alice",
            hostname: b"pc",
            message: b"",
            filename: &filename,
            file_id: 0x12,
            size: 1,
            modified_time: 2,
            file_attributes: 1,
            encoding: MessageEncoding::Cp932,
        })
        .unwrap();
        assert!(
            !bytes
                .windows("日本語.txt".len())
                .any(|window| { window == "日本語.txt".as_bytes() })
        );
    }

    #[test]
    fn rejects_nul_and_terminal_control_bytes_in_message() {
        assert_eq!(
            encode_send_message(1, b"alice", b"pc", b"hello\0world"),
            Err(EncodeError::ContainsNul)
        );
        assert_eq!(
            encode_send_message(1, b"alice", b"pc", b"hello\x1b[31m"),
            Err(EncodeError::UnsupportedControl)
        );
    }

    #[test]
    fn rejects_message_over_body_limit_before_datagram_limit() {
        let body = vec![b'a'; MAX_PACKET_SIZE];
        assert_eq!(
            encode_send_message(1, b"alice", b"pc", &body),
            Err(EncodeError::MessageTooLong)
        );
    }

    #[test]
    fn rejects_unrepresentable_local_identity() {
        assert_eq!(
            encode_answer_entry(1, b"", b"pc"),
            Err(EncodeError::EmptyIdentity)
        );
        assert_eq!(
            encode_answer_entry(1, b"alice:admin", b"pc"),
            Err(EncodeError::ContainsDelimiter)
        );
        let too_long = vec![b'x'; MAX_IDENTITY_BYTES + 1];
        assert_eq!(
            encode_answer_entry(1, &too_long, b"pc"),
            Err(EncodeError::IdentityTooLong)
        );
    }

    #[test]
    fn receives_and_replies_to_the_original_source() {
        let mut transport = UdpTransport::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        transport
            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        sender
            .send_to(b"1:5:bob:remote:1:", transport.local_addr().unwrap())
            .unwrap();

        let mut buffer = [0_u8; RECEIVE_BUFFER_SIZE];
        let received = transport.recv_from(&mut buffer).unwrap();
        let event = received.classify().unwrap();
        let target = received.reply_target();
        let transition = ipmsgsec_protocol_core::apply_discovery_event(
            &ipmsgsec_protocol_core::ProtocolState::empty(),
            &event,
            target,
            10,
        )
        .unwrap();
        let action = transition.actions.get(0).unwrap();

        transport
            .send_action(&received, action, 99, b"alice", b"local")
            .unwrap();

        let mut reply = [0_u8; 128];
        let (length, source) = sender.recv_from(&mut reply).unwrap();
        assert_eq!(source, transport.local_addr().unwrap());
        let parsed = parse_packet(&reply[..length]).unwrap();
        assert_eq!(parsed.command, CommandKind::AnswerEntry);
        assert_eq!(parsed.username, b"alice");
        assert_eq!(parsed.hostname, b"local");
    }

    #[test]
    fn rejects_datagrams_larger_than_the_core_limit() {
        let mut transport = UdpTransport::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        transport
            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        let oversized = vec![b'x'; RECEIVE_BUFFER_SIZE];
        sender
            .send_to(&oversized, transport.local_addr().unwrap())
            .unwrap();

        let mut buffer = [0_u8; RECEIVE_BUFFER_SIZE];
        let error = transport.recv_from(&mut buffer).unwrap_err();
        assert!(matches!(
            error,
            ReceiveError::PacketTooLarge {
                observed_at_least: RECEIVE_BUFFER_SIZE,
                maximum: MAX_PACKET_SIZE,
                ..
            }
        ));
    }
}
