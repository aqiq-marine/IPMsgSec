//! Bounded boundary types for untrusted IP Messenger datagrams.
//!
//! Parsing lives in the Verus-enabled parser module. The size wrapper is the
//! transport-facing boundary type; parse_packet also checks the size itself
//! so callers cannot bypass the limit by passing a raw slice.

/// A datagram that passed the application-level size bound.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BoundedDatagram<'a> {
    bytes: &'a [u8],
}

/// The input datagram exceeded MAX_PACKET_SIZE.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PacketTooLarge {
    pub actual: usize,
    pub maximum: usize,
}

impl<'a> BoundedDatagram<'a> {
    /// Validate size without allocating or copying.
    pub fn new(bytes: &'a [u8]) -> Result<Self, PacketTooLarge> {
        if bytes.len() <= MAX_PACKET_SIZE {
            Ok(Self { bytes })
        } else {
            Err(PacketTooLarge {
                actual: bytes.len(),
                maximum: MAX_PACKET_SIZE,
            })
        }
    }

    pub fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

pub mod attachment;
pub mod composition_contract;
pub mod discovery;
pub mod discovery_metadata;
pub mod execution_contract;
pub mod file_request;
pub mod parser;
pub mod protocol;
pub mod state;
pub mod transport_contract;

pub use attachment::{
    Attachment, AttachmentList, AttachmentOffer, AttachmentParseError, IPMSG_FILE_LIST_SEPARATOR,
    IPMSG_FILE_REGULAR, MAX_ATTACHMENT_COUNT, MAX_ATTACHMENT_FILENAME_BYTES,
    parse_attachment_offer,
};
pub use composition_contract::{CompositionError, parse_and_apply_discovery, parse_and_classify};
pub use discovery::{
    ActionList, DiscoveryError, DiscoveryTransition, MAX_ACTIONS, ProtocolAction,
    ProtocolEventTransition, ProtocolState, ReplyTarget, apply_discovery_event,
    apply_protocol_event,
};
pub use discovery_metadata::{DiscoveryData, DiscoveryDataError, parse_discovery_data};
pub use execution_contract::{
    CoreEffect, core_effect_is_non_executing, protocol_action_is_non_executing,
    protocol_event_is_non_executing,
};
pub use file_request::{FileDataRequest, FileRequestParseError, parse_file_data_request};
pub use parser::{CommandKind, MAX_PACKET_SIZE, Packet, ParseError, parse_packet};
pub use protocol::{
    DISCOVERY_KNOWN_CAPABILITY_FLAGS, IPMSG_ABSENCEOPT, IPMSG_ANSREADMSG, IPMSG_CAPUTF8OPT,
    IPMSG_FILEATTACHOPT, IPMSG_GETABSENCEINFO, IPMSG_READCHECKOPT, IPMSG_READMSG, IPMSG_SECRETOPT,
    IPMSG_SENDABSENCEINFO, IPMSG_SENDCHECKOPT, IPMSG_UTF8OPT, MAX_MESSAGE_BODY_BYTES,
    MessageEncoding, PeerIdentity, PeerJoinKind, ProtocolError, ProtocolEvent,
    classify_file_data_request, classify_packet,
};
pub use state::{
    MAX_IDENTITY_BYTES, MAX_PEERS, Peer, PeerEvent, PeerState, StateError, TransitionOutcome,
    TransitionResult, apply_event,
};
pub use transport_contract::{
    RECEIVE_BUFFER_SIZE as VERIFIED_RECEIVE_BUFFER_SIZE, TransportBoundaryError,
    only_transport_action, validate_received_length,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_empty_datagram_at_boundary_layer() {
        let datagram = BoundedDatagram::new(&[]).expect("empty is within size bound");
        assert!(datagram.is_empty());
    }

    #[test]
    fn accepts_exact_limit() {
        let bytes = vec![0_u8; MAX_PACKET_SIZE];
        let datagram = BoundedDatagram::new(&bytes).expect("exact limit is accepted");
        assert_eq!(datagram.len(), MAX_PACKET_SIZE);
    }

    #[test]
    fn rejects_one_byte_over_limit() {
        let bytes = vec![0_u8; MAX_PACKET_SIZE + 1];
        let error = BoundedDatagram::new(&bytes).expect_err("oversized input is rejected");
        assert_eq!(error.actual, MAX_PACKET_SIZE + 1);
        assert_eq!(error.maximum, MAX_PACKET_SIZE);
    }
}
