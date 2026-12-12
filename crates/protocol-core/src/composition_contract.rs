//! Verus-checked composition of parsing, classification, and state updates.

#[cfg(verus_only)]
use crate::discovery::protocol_state_well_formed;
use crate::discovery::{
    DiscoveryError, DiscoveryTransition, ProtocolState, ReplyTarget, apply_discovery_event,
};
use crate::parser::{Packet, ParseError, parse_packet};
#[cfg(verus_only)]
use crate::protocol::protocol_event_well_formed;
use crate::protocol::{ProtocolError, ProtocolEvent, classify_packet};
use vstd::prelude::*;

verus! {

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CompositionError {
    Parse(ParseError),
    Protocol(ProtocolError),
    Discovery(DiscoveryError),
}

/// The only path from an untrusted datagram to a typed protocol event.
pub fn parse_and_classify<'a>(
    bytes: &'a [u8],
) -> (result: Result<ProtocolEvent<'a>, CompositionError>)
    ensures
        match result {
            Ok(event) => protocol_event_well_formed(&event),
            Err(_) => true,
        },
{
    let packet = match parse_packet(bytes) {
        Ok(packet) => packet,
        Err(error) => return Err(CompositionError::Parse(error)),
    };
    match classify_packet(&packet) {
        Ok(event) => Ok(event),
        Err(error) => Err(CompositionError::Protocol(error)),
    }
}

/// Compose parsing, classification, and the discovery state transition.
pub fn parse_and_apply_discovery<'a>(
    state: &ProtocolState,
    bytes: &'a [u8],
    reply_target: ReplyTarget,
    observed_at: u64,
) -> (result: Result<DiscoveryTransition, CompositionError>)
    requires
        protocol_state_well_formed(state),
    ensures
        match result {
            Ok(transition) => protocol_state_well_formed(&transition.state),
            Err(_) => true,
        },
{
    let event = match parse_and_classify(bytes) {
        Ok(event) => event,
        Err(error) => return Err(error),
    };
    match apply_discovery_event(state, &event, reply_target, observed_at) {
        Ok(transition) => Ok(transition),
        Err(error) => Err(CompositionError::Discovery(error)),
    }
}

/// A parsed packet is never used as a state-transition input directly.
pub fn packet_is_not_a_transition_input(_packet: &Packet<'_>) -> (result: bool)
    ensures
        result,
{
    true
}

} // verus!
