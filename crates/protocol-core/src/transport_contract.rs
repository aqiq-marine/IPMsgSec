//! Verus-checked contracts for the transport/core boundary.
//!
//! The socket API itself remains outside the proof boundary. This module
//! proves the pure obligations that the adapter must establish before calling
//! the protocol core and the only-action relation it may consume afterward.

use crate::{MAX_PACKET_SIZE, ProtocolAction};
use vstd::prelude::*;

verus! {

/// The UDP adapter allocates one extra byte to make truncation observable.
pub const RECEIVE_BUFFER_SIZE: usize = MAX_PACKET_SIZE + 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransportBoundaryError {
    DatagramTooLarge,
}

/// Validate the length returned by the socket before creating a bounded
/// datagram or invoking the parser.
pub fn validate_received_length(
    length: usize,
) -> (result: Result<usize, TransportBoundaryError>)
    ensures
        match result {
            Ok(accepted) => accepted == length && length <= MAX_PACKET_SIZE,
            Err(_) => length > MAX_PACKET_SIZE,
        },
{
    if length > MAX_PACKET_SIZE {
        Err(TransportBoundaryError::DatagramTooLarge)
    } else {
        Ok(length)
    }
}

/// Return the sole abstract action that a transport may emit for a discovery
/// transition. `ActionList` is structurally limited to one action.
pub fn only_transport_action(
    actions: &crate::ActionList,
) -> (result: Option<ProtocolAction>)
    ensures
        result == crate::discovery::first_action(actions),
{
    actions.get(0)
}

} // verus!
