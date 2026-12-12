# Verification Strategy

## Objective

Use Rust and Verus to establish machine-checked properties of a small protocol core. Build explicit contracts and proof obligations incrementally instead of attempting a whole-application proof at once.

## Verification milestone: three core claims

This milestone records the three claims that define the current proof scope.
They are formalized over the pure protocol core, not over the complete
executable. `MAX_PACKET_SIZE` and all other bounds below are protocol-core
constants, not promises about unlimited traffic or system-wide resources.

### Claim 1 — bounded parser totality and controlled failure

The parser must return a typed success or a structured error for every input
within its declared bound, and parsing must not mutate protocol state:

```text
len(input) <= MAX_PACKET_SIZE
    ==> parse_packet(input) == Ok(packet) || parse_packet(input) == Err(error)

parse_packet(input) == Err(error)
    ==> state_after == state_before
```

The associated Verus obligations cover all delimiter branches, decimal-field
validation, truncation, unsupported values, and the absence of partial state
updates. This is bounded totality; it is not a guarantee against an
unbounded packet stream.

### Claim 2 — bounds and arithmetic safety

Every access and derived length used by the parser must be justified by the
input bound, and checked arithmetic must not be bypassed:

```text
len(input) <= MAX_PACKET_SIZE
    ==> every_slice_access_is_in_bounds(input)
        && every_input_derived_offset_is_valid(input)
        && no_unvalidated_length_drives_allocation(input)
```

The claim is supported by Verus contracts and checked executable operations.
It covers the verified core's model and code paths; it does not prove the
behavior of the OS, compiler, socket implementation, or dependencies.

### Additional claim — received message data has no execution effect

The core's effect vocabulary contains only data delivery, state transition,
and typed protocol response. For every core event and response action:

```text
event : ProtocolEvent
    ==> non_executing(event)

action : ProtocolAction
    ==> non_executing(action)

effect : CoreEffect
    ==> !is_process_execution(effect)
```

Verus checks these exhaustive finite-enum cases in
`execution_contract.rs`. In particular, the message body remains a borrowed
byte slice inside a data event; it cannot become a shell command or dynamic
loader request within the verified core. This theorem does not prove the
absence of process execution in the unverified CLI, desktop shell, OS, or
third-party dependencies.

### Claim 3 — state-invariant preservation

For a state satisfying `I`, accepted events preserve `I`, while rejected
events preserve the original state:

```text
I(state) && transition(state, event) == Accepted(next)
    ==> I(next)

transition(state, event) == Rejected(error)
    ==> next_state == state
```

For the current peer table, `I` means: peer count is at most `MAX_PEERS`,
identities are non-empty and at most `MAX_IDENTITY_BYTES`, and no two entries
have the same byte-exact username/hostname pair. The proof does not cover
expiration, freshness ordering, UDP event delivery, or network integration.

### Evidence status

These are theorem shapes, not blanket claims that the whole application is
verified. A claim is **Proved** only for the exact source revision and pinned
Verus configuration recorded by CI. Tests and fuzzing are complementary
evidence and do not substitute for the Verus proof. The current CI evidence
for the parser and peer-state targets is recorded below.

### Additional claim — parser/state-transition composition

The core now exposes and verifies the composed path:

```text
parse_and_apply_discovery(state, bytes, target, time)
    == Ok(next)
    ==> parse_packet(bytes) == Ok(packet)
        && classify_packet(packet) == Ok(event)
        && protocol_state_well_formed(next.state)
```

The implementation has no call from raw `bytes` directly to
`apply_discovery_event`: parsing and classification must first produce a
typed `ProtocolEvent`. Parse, classification, and discovery errors return
before a transition result is produced. The transition contract then proves
the resulting state invariant. This is the core composition theorem; the
application worker's socket/event loop and OS behavior remain outside Verus.

### Additional claim — complete event transition coverage

`apply_protocol_event` exhaustively matches every current `ProtocolEvent`
variant. Its theorem is:

```text
I(state) && apply_protocol_event(state, event) == Ok(result)
    ==> result is either
        Updated(next) && I(next.state)
        or StatePreserved { state: same_state, actions: empty }
```

Peer join/depart events use the verified peer transition. Message, read,
file-offer, and absence-information events are explicitly accepted as
state-preserving no-ops because the current core state contains no message
history or absence-information state. This is complete coverage of the
current event enum, not a claim that those future stateful features are
already implemented.

### Claim 4 — transport/core boundary refinement

The core now contains a Verus-checked boundary contract used by the UDP
adapter:

```text
validate_received_length(length) == Ok(accepted)
    ==> accepted == length && length <= MAX_PACKET_SIZE

validate_received_length(length) == Err(_)
    ==> length > MAX_PACKET_SIZE

only_transport_action(actions) == action
    ==> action == actions.get(0)
```

The UDP receive path calls `validate_received_length` before constructing a
`BoundedDatagram` or invoking `parse_packet`, and the action accessor exposes
only the single action produced by the core discovery transition. This proves
the pure adapter obligations and their call-site usage, but not the behavior
of `UdpSocket::recv_from`, `UdpSocket::send_to`, the OS, packet delivery, or
the absence of other callers in an arbitrary deployment. Those remain
explicit trust-boundary assumptions.

## Evidence levels

- **Designed:** intended property, not yet implemented.
- **Tested:** supported by tests; not a formal proof.
- **Proved:** Verus successfully discharged the stated theorem for the exact source revision and configuration.
- **Assumed:** relied upon but not proved in this repository.
- **Out of scope:** deliberately not covered.

Do not use "verified" without identifying target module, theorem, tool version, source revision, and assumptions.

## Phase 1 — parser

The first parser implementation lives in `crates/protocol-core/src/parser.rs`. It is part of the runtime crate and is written inside the Verus `verus!` macro, so the same function is compiled by ordinary Cargo and selected for Verus verification. The crate opts into Cargo-Verus with `[package.metadata.verus]`.

Its current interface is:

```rust
fn parse_packet(input: &[u8]) -> Result<Packet, ParseError>
```

The parser splits exactly the first five ':' delimiters, retains the rest as opaque bytes, parses decimal fields with pre-multiplication overflow checks, and separates the low command byte from the upper option flags. Unknown command IDs remain an explicit `Unsupported` variant.

Two helper contracts now state useful local properties:
- `find_delimiter` returns the first colon at or after the cursor, or proves there is no colon in the remaining suffix.
- `parse_decimal` returning `Ok(value)` implies every input byte is an ASCII decimal digit and `value` equals the mathematical base-10 interpretation of the complete input sequence. A recursive ghost function defines that interpretation, and a push lemma connects one loop iteration to the next. The accumulator checks the u64 overflow condition before multiplication and addition.

The command classifier has a separate logical relation, `command_matches`, connecting each runtime variant to its wire ID. The parser's success postcondition includes non-empty identity fields, the supported version, bounded body length, correct option-bit extraction, and consistency between the command variant and low command byte.

The current test suite contains 16 parser tests and 3 boundary-type tests. Parser cases include successful parsing, colons in the body, option flags, unknown and maximum command values, truncation, missing delimiters, empty identity fields, malformed numeric fields, overflow, unsupported versions, empty additional data, oversized datagrams, maximum packet numbers, leading zeroes, and exhaustive one-/two-byte inputs. These tests are not formal proofs.

Proof obligations:
1. Every input slice satisfying the maximum-length precondition returns a result.
2. The delimiter helper returns the first delimiter, or establishes its absence.
3. Successful decimal parsing implies all bytes are decimal digits; checked accumulation cannot overflow.
4. Every slice access is within bounds.
5. Arithmetic used for offsets and lengths cannot overflow or wrap into an invalid access.
6. Successful parsing produces a value satisfying the Packet invariant and command-ID relation.
7. Failed parsing has no side effects.
8. The parser does not allocate based on an unvalidated packet-supplied length.

Start with simple cursor-based parsing and explicit remaining-length checks. Avoid complex generic parsers until the proof baseline is stable.

## Phase 2 — state transitions

Define a state invariant I(s), for example:
- Peer count is at most MAX_PEERS.
- Message count is at most MAX_MESSAGES.
- Peer identifiers are unique.
- Every peer field is within its declared bound.
- Every message body is within MAX_MESSAGE_BYTES.
- Only supported event variants enter the transition function.

Prove:
```text
I(s) ==> I(transition(s, event))
```

for each event variant. If transitions can be rejected, prove rejection preserves the original state. Prefer immutable input + returned output or a verified transition delta.

The first peer-table transition implementation lives in `crates/protocol-core/src/state.rs`. It models a bounded observed-peer cache with a maximum of 64 peers and 64 bytes per identity field. `PeerEvent::Joined` adds a peer; `PeerEvent::Departed` removes an exact byte-identity match. A repeated join is an idempotent no-op and retains the first observation timestamp. Unknown departures are no-ops. Expiration and timestamp refresh are deferred. Invalid identities and capacity overflow return errors without mutating the input state.

The state invariant is intended to establish:
- Peer count is at most `MAX_PEERS`.
- Every username and hostname is non-empty and at most `MAX_IDENTITY_BYTES`.
- No two entries have the same byte-exact username/hostname pair.

The transition takes the observation timestamp as an explicit input. It does not read a clock, perform I/O, or mutate the supplied state. Tests cover add, duplicate idempotency, departure, unknown departure, invalid identity, and capacity overflow. The transition proof covers bounded peer count, valid identity lengths, uniqueness of byte-exact identities, copy preservation, insertion, and removal. It does not prove expiration, freshness ordering, or network integration.

## Phase 3 — composition

Show that the transport adapter supplies only byte slices satisfying parser preconditions and that the core's returned response is the only protocol output emitted by the adapter.

This may initially be a code review and integration-test boundary rather than a full formal refinement proof. State that limitation honestly. A whole-application claim requires an argument connecting the deployed executable to the verified core.

## Information-flow follow-up

For a later confidentiality milestone:
1. Classify state fields as public, internal, or secret.
2. Define attacker-observable outputs (payloads, lengths, error categories, termination, and optionally timing).
3. Define a low-equivalence relation between states.
4. Prove equivalent public states yield equivalent observations after the same attacker inputs.
5. Include all output and error paths; do not only inspect the happy path.

```text
low_equivalent(s1, s2)
    ==> observe(run(s1, attacker_inputs))
        == observe(run(s2, attacker_inputs))
```

The relation must account for intentionally public information, such as a hostname if the protocol explicitly advertises it.

## Toolchain and reproducibility

- Pin a specific Verus revision and compatible Rust toolchain when implementation begins.
- Pin dependencies and commit the lockfile for executable crates.
- Record the verifier command used by CI.
- Ensure CI fails if a proof target is omitted, skipped, or fails.
- Keep a minimal smoke-proof target to detect toolchain drift.
- Do not state commands or version compatibility as facts until confirmed against the selected Verus revision.

## Complementary validation

- Unit tests for parser branches and state transitions.
- Property-based testing for invariants and round trips where appropriate.
- Coverage-guided fuzzing of the parser.
- Interoperability tests against existing clients.
- Static analysis and dependency review.

These techniques find defects but do not replace proofs.

## Proof review checklist

- What exact source code is covered?
- What are the input preconditions?
- Are attacker-controlled values unconstrained except for documented bounds?
- Does the theorem cover all branches and enum variants?
- Are assumptions bypassing the property?
- Is external behavior modeled faithfully?
- Is the verified function actually called by the application?
- Can an unverified adapter alter/reinterpret data after the proof boundary?
- Does the claim overstate what the theorem establishes?


## Initial executable proof baseline

The repository contains verification/smoke.rs, a standalone checked-offset arithmetic target, and a Cargo-Verus-enabled protocol-core crate. The runtime parser is written inside the crate's verus! module and is selected by the CI command `cargo verus verify -p ipmsgsec-protocol-core`. This design avoids a second proof-only parser. The current CI evidence is recorded below; parser and state proof targets are both included in the same Cargo-Verus command.


## Current CI evidence

For commit `7196eb70a6d3267960403879d0f72309a98f54bc`, [CI run 42449096346](https://github.com/aqiq-marine/IPMsgSec/actions/runs/42449096346) completed successfully:

- Standalone smoke proof: 2 verified, 0 errors.
- Parser module: 2,159 verified, 0 errors.
- Peer-state module: 34 verified, 0 errors.
- Rust tests: 26 passed.
- Formatting and Clippy: passed.

The peer-state proof covers the state invariant and its preservation by copying, bounded insertion, and removal. This is not a proof of UDP behavior, peer freshness, event ordering, or whole-process security.


## PR 5 text-message increment evidence

For commit `2f160c6271ac88df7178859b35861e36542af672`, [CI run 42453299265](https://github.com/aqiq-marine/IPMsgSec/actions/runs/42453299265) completed successfully:

- Standalone smoke proof: 2 verified, 0 errors.
- Parser proof target: 2,159 verified, 0 errors.
- Runtime protocol-core verification target: 57 verified, 0 errors.
- Rust tests: 67 passed across the workspace, including CLI subprocess discovery and text-message delivery tests.
- Formatting and Clippy: passed.

The added message-size, option-flag, empty-body, and NUL-extension checks are part of the runtime protocol-core source. The UDP encoder and CLI remain unverified. The loopback message-delivery test establishes local UDP composition only; it does not establish delivery over a real LAN or compatibility with external IP Messenger clients.
