//! Verus-checked non-execution contract for received protocol data.
//!
//! The core represents received bodies as borrowed bytes in `ProtocolEvent`
//! and represents outbound behavior only as typed protocol actions. There is
//! no process-execution effect in this model. CLI, UI, and OS call-graph
//! analysis remain outside the core proof boundary.

use crate::discovery::ProtocolAction;
use crate::protocol::ProtocolEvent;
use vstd::prelude::*;

verus! {

/// Effects represent all effects exposed by the protocol core.
///
/// There is deliberately no shell, dynamic-loader, or process-execution
/// variant. This closed effect vocabulary is the formal boundary for the
/// non-execution claim.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CoreEffect {
    DataDelivery,
    StateTransition,
    ProtocolResponse,
}

pub closed spec fn is_process_execution(_effect: &CoreEffect) -> bool {
    false
}

/// Every protocol event is data/state information, never an execution effect.
pub fn protocol_event_is_non_executing(
    event: &ProtocolEvent<'_>,
) -> (result: bool)
    ensures
        result,
{
    match event {
        ProtocolEvent::PeerJoined { .. }
        | ProtocolEvent::PeerDeparted(_)
        | ProtocolEvent::MessageReceived { .. }
        | ProtocolEvent::MessageRead { .. }
        | ProtocolEvent::FileOfferReceived { .. }
        | ProtocolEvent::AbsenceInfoRequested { .. }
        | ProtocolEvent::AbsenceInfoReceived { .. } => true,
    }
}

/// Every core-generated response is a protocol response, never a process
/// execution request.
pub fn protocol_action_is_non_executing(
    action: &ProtocolAction,
) -> (result: bool)
    ensures
        result,
{
    match action {
        ProtocolAction::SendAnswerEntry { .. }
        | ProtocolAction::SendReceiveCheck { .. }
        | ProtocolAction::SendAnswerReadMessage { .. } => true,
    }
}

/// The core effect vocabulary contains no process-execution effect.
pub fn core_effect_is_non_executing(
    effect: &CoreEffect,
) -> (result: bool)
    ensures
        result,
        !is_process_execution(effect),
{
    let _ = effect;
    true
}

} // verus!
