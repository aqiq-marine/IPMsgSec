//! Bounded, single-owner application worker for UDP session lifecycle.
//!
//! The worker thread exclusively owns the UDP transport, protocol session,
//! packet-number allocator, and observed peer endpoints. Frontends communicate
//! through bounded command/event channels and receive only owned DTOs.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TryRecvError, TrySendError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ipmsgsec_transport_tcp::{
    configure_stream, encode_get_file_data_request, parse_request_packet, read_request_packet,
    serve_validated_file_range,
};
use ipmsgsec_transport_udp::{
    FileOfferPacket, RECEIVE_BUFFER_SIZE, ReceiveError, UdpTransport, decode_text_body,
    encode_broadcast_absence, encode_broadcast_entry, encode_broadcast_exit, encode_file_offer,
    encode_read_message, encode_send_absence_info, encode_text_body,
};

use crate::{
    AppEvent, ApplicationSession, PeerInfo, TextEncoding, encode_message_for_peer_with_read_check,
};

const DEFAULT_QUEUE_CAPACITY: usize = 64;
const MAX_QUEUE_CAPACITY: usize = 1024;
const MAX_FILE_OFFERS: usize = 64;
const MAX_FILENAME_COLLISION_ATTEMPTS: u32 = 100;
const MAX_READ_NOTIFICATIONS: usize = 64;
const RECEIVE_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Configuration for one running application session.
#[derive(Clone, Debug)]
pub struct ApplicationConfig {
    pub bind_address: SocketAddr,
    pub announce_to: Vec<SocketAddr>,
    pub username: Vec<u8>,
    pub hostname: Vec<u8>,
    pub absence_notice: Vec<u8>,
    pub command_queue_capacity: usize,
    pub event_queue_capacity: usize,
}

impl ApplicationConfig {
    pub fn new(
        bind_address: SocketAddr,
        announce_to: Vec<SocketAddr>,
        username: impl Into<Vec<u8>>,
        hostname: impl Into<Vec<u8>>,
    ) -> Self {
        Self {
            bind_address,
            announce_to,
            username: username.into(),
            hostname: hostname.into(),
            absence_notice: b"Not absence mode".to_vec(),
            command_queue_capacity: DEFAULT_QUEUE_CAPACITY,
            event_queue_capacity: DEFAULT_QUEUE_CAPACITY,
        }
    }
}

/// State-change and diagnostic events emitted by the worker.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SessionEvent {
    Started {
        local_address: SocketAddr,
    },
    Protocol {
        source: SocketAddr,
        event: AppEvent,
    },
    MessageSubmitted {
        target: SocketAddr,
        encoding: TextEncoding,
    },
    FileOfferSent {
        target: SocketAddr,
        packet_id: u64,
        file_id: u64,
    },
    TransportError {
        message: String,
    },
    /// Number of events dropped because the bounded event queue was full.
    /// The worker never blocks on a slow UI; overload is surfaced explicitly.
    EventsDropped {
        count: u64,
    },
    Stopped,
}

/// One observed peer endpoint. The address and identity are observations,
/// not authenticated identity claims.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeerEndpoint {
    pub address: SocketAddr,
    pub peer: PeerInfo,
}

/// An owned snapshot queried independently of the event stream.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionSnapshot {
    pub running: bool,
    pub is_absent: bool,
    pub peers: Vec<PeerEndpoint>,
}

/// Errors returned by the frontend-facing service handle.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ServiceError {
    InvalidQueueCapacity,
    InvalidConfiguration,
    CommandQueueFull,
    WorkerStopped,
    WorkerPanicked,
    OperationFailed,
    FileTransferFailed(String),
    PeerNotObserved,
    MessageEncodingFailed,
    DatagramSendFailed,
}

impl std::fmt::Display for ServiceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidQueueCapacity => write!(
                f,
                "queue capacity must be between 1 and {MAX_QUEUE_CAPACITY}"
            ),
            Self::InvalidConfiguration => write!(f, "invalid application session configuration"),
            Self::CommandQueueFull => write!(f, "application command queue is full"),
            Self::WorkerStopped => write!(f, "application worker has stopped"),
            Self::WorkerPanicked => write!(f, "application worker panicked"),
            Self::OperationFailed => write!(f, "application operation failed"),
            Self::FileTransferFailed(message) => write!(f, "file transfer failed: {message}"),
            Self::PeerNotObserved => write!(f, "target is not a currently observed peer"),
            Self::MessageEncodingFailed => {
                write!(f, "message cannot be encoded for the target peer")
            }
            Self::DatagramSendFailed => write!(f, "UDP datagram could not be submitted"),
        }
    }
}

impl std::error::Error for ServiceError {}

enum WorkerCommand {
    Discover(SyncSender<Result<(), ServiceError>>),
    SetPresence {
        is_absent: bool,
        reply: SyncSender<Result<(), ServiceError>>,
    },
    SendMessage {
        target: SocketAddr,
        text: String,
        reply: SyncSender<Result<TextEncoding, ServiceError>>,
    },
    MarkMessageRead {
        target: SocketAddr,
        packet_id: u64,
        reply: SyncSender<Result<(), ServiceError>>,
    },
    SendFile {
        target: SocketAddr,
        path: PathBuf,
        message: String,
        reply: SyncSender<Result<(), ServiceError>>,
    },
    AcceptFile {
        source: SocketAddr,
        packet_id: u64,
        file_id: u64,
        destination: PathBuf,
        reply: SyncSender<Result<PathBuf, ServiceError>>,
    },
    Snapshot(SyncSender<SessionSnapshot>),
    Stop,
}

/// Thread-safe command facade. Clones share one bounded command queue.
#[derive(Clone)]
pub struct ApplicationHandle {
    commands: SyncSender<WorkerCommand>,
}

impl ApplicationHandle {
    pub fn discover(&self) -> Result<(), ServiceError> {
        let (reply, result) = mpsc::sync_channel(1);
        self.try_send(WorkerCommand::Discover(reply))?;
        result.recv().map_err(|_| ServiceError::WorkerStopped)?
    }

    /// Broadcast the local absence/presence state to configured destinations.
    pub fn set_presence(&self, is_absent: bool) -> Result<(), ServiceError> {
        let (reply, result) = mpsc::sync_channel(1);
        self.try_send(WorkerCommand::SetPresence { is_absent, reply })?;
        result.recv().map_err(|_| ServiceError::WorkerStopped)?
    }

    /// Submit text to an observed peer endpoint.
    ///
    /// Success means the local UDP socket accepted the datagram; it does not
    /// establish remote receipt or display.
    pub fn send_message(
        &self,
        target: SocketAddr,
        text: impl Into<String>,
    ) -> Result<TextEncoding, ServiceError> {
        let (reply, result) = mpsc::sync_channel(1);
        self.try_send(WorkerCommand::SendMessage {
            target,
            text: text.into(),
            reply,
        })?;
        result.recv().map_err(|_| ServiceError::WorkerStopped)?
    }

    /// Notify a peer that one received message has been opened.
    pub fn mark_message_read(
        &self,
        target: SocketAddr,
        packet_id: u64,
    ) -> Result<(), ServiceError> {
        let (reply, result) = mpsc::sync_channel(1);
        self.try_send(WorkerCommand::MarkMessageRead {
            target,
            packet_id,
            reply,
        })?;
        result.recv().map_err(|_| ServiceError::WorkerStopped)?
    }

    /// Offer one regular file to an observed peer. The worker owns file access
    /// and keeps the offer alive for subsequent TCP GETFILEDATA requests.
    pub fn send_file(
        &self,
        target: SocketAddr,
        path: impl Into<PathBuf>,
        message: impl Into<String>,
    ) -> Result<(), ServiceError> {
        let (reply, result) = mpsc::sync_channel(1);
        self.try_send(WorkerCommand::SendFile {
            target,
            path: path.into(),
            message: message.into(),
            reply,
        })?;
        result.recv().map_err(|_| ServiceError::WorkerStopped)?
    }

    pub fn accept_file(
        &self,
        source: SocketAddr,
        packet_id: u64,
        file_id: u64,
        destination: impl Into<PathBuf>,
    ) -> Result<PathBuf, ServiceError> {
        let (reply, result) = mpsc::sync_channel(1);
        self.try_send(WorkerCommand::AcceptFile {
            source,
            packet_id,
            file_id,
            destination: destination.into(),
            reply,
        })?;
        result.recv().map_err(|_| ServiceError::WorkerStopped)?
    }

    pub fn snapshot(&self) -> Result<SessionSnapshot, ServiceError> {
        let (reply, result) = mpsc::sync_channel(1);
        self.try_send(WorkerCommand::Snapshot(reply))?;
        result.recv().map_err(|_| ServiceError::WorkerStopped)
    }

    fn try_send(&self, command: WorkerCommand) -> Result<(), ServiceError> {
        self.commands
            .try_send(command)
            .map_err(|error| match error {
                mpsc::TrySendError::Full(_) => ServiceError::CommandQueueFull,
                mpsc::TrySendError::Disconnected(_) => ServiceError::WorkerStopped,
            })
    }
}

/// Running session. Dropping it requests shutdown and joins the worker.
pub struct ApplicationService {
    handle: ApplicationHandle,
    events: Receiver<SessionEvent>,
    worker: Option<JoinHandle<()>>,
    local_address: SocketAddr,
}

impl ApplicationService {
    pub fn start(config: ApplicationConfig) -> Result<Self, ServiceError> {
        if config.command_queue_capacity == 0
            || config.event_queue_capacity == 0
            || config.command_queue_capacity > MAX_QUEUE_CAPACITY
            || config.event_queue_capacity > MAX_QUEUE_CAPACITY
        {
            return Err(ServiceError::InvalidQueueCapacity);
        }
        if config.announce_to.is_empty()
            || !config.bind_address.is_ipv4()
            || config.announce_to.iter().any(|address| !address.is_ipv4())
            || config.username.is_empty()
            || config.hostname.is_empty()
            || config.username.len() > 64
            || config.hostname.len() > 64
            || config.username.contains(&b':')
            || config.hostname.contains(&b':')
        {
            return Err(ServiceError::InvalidConfiguration);
        }

        let transport =
            UdpTransport::bind(config.bind_address).map_err(|_| ServiceError::OperationFailed)?;
        transport
            .set_broadcast(true)
            .map_err(|_| ServiceError::OperationFailed)?;
        transport
            .set_read_timeout(Some(RECEIVE_POLL_INTERVAL))
            .map_err(|_| ServiceError::OperationFailed)?;
        let local_address = transport
            .local_addr()
            .map_err(|_| ServiceError::OperationFailed)?;
        let file_listener =
            TcpListener::bind(config.bind_address).map_err(|_| ServiceError::OperationFailed)?;
        file_listener
            .set_nonblocking(true)
            .map_err(|_| ServiceError::OperationFailed)?;

        let (command_tx, command_rx) = mpsc::sync_channel(config.command_queue_capacity);
        let (event_tx, event_rx) = mpsc::sync_channel(config.event_queue_capacity);
        let worker = thread::Builder::new()
            .name("ipmsgsec-session".to_owned())
            .spawn(move || run_worker(config, transport, file_listener, command_rx, event_tx))
            .map_err(|_| ServiceError::OperationFailed)?;

        Ok(Self {
            handle: ApplicationHandle {
                commands: command_tx,
            },
            events: event_rx,
            worker: Some(worker),
            local_address,
        })
    }

    pub fn handle(&self) -> ApplicationHandle {
        self.handle.clone()
    }

    pub fn local_address(&self) -> SocketAddr {
        self.local_address
    }

    pub fn try_recv_event(&self) -> Result<SessionEvent, mpsc::TryRecvError> {
        self.events.try_recv()
    }

    pub fn recv_event_timeout(&self, timeout: Duration) -> Result<SessionEvent, RecvTimeoutError> {
        self.events.recv_timeout(timeout)
    }

    pub fn snapshot(&self) -> Result<SessionSnapshot, ServiceError> {
        self.handle.snapshot()
    }

    /// Request a graceful stop, broadcast BR_EXIT, and join the worker.
    pub fn shutdown(mut self) -> Result<(), ServiceError> {
        self.stop_and_join()
    }

    fn stop_and_join(&mut self) -> Result<(), ServiceError> {
        if let Some(worker) = self.worker.take() {
            let stop_result = self.handle.commands.send(WorkerCommand::Stop);
            let join_result = worker.join();
            if join_result.is_err() {
                return Err(ServiceError::WorkerPanicked);
            }
            if stop_result.is_err() {
                return Err(ServiceError::WorkerStopped);
            }
        }
        Ok(())
    }
}

impl Drop for ApplicationService {
    fn drop(&mut self) {
        let _ = self.stop_and_join();
    }
}

struct PacketNumbers {
    next: u64,
}

struct FileOffer {
    path: PathBuf,
    packet_id: u64,
    file_id: u64,
    size: u64,
}

struct IncomingOffer {
    packet_id: u64,
    file_id: u64,
    filename: Vec<u8>,
    size: u64,
    encoding: TextEncoding,
}

struct FileOfferRequest {
    target: SocketAddr,
    path: PathBuf,
    message: String,
}

struct FileOfferContext<'a> {
    config: &'a ApplicationConfig,
    packet_numbers: &'a mut PacketNumbers,
    peers: &'a HashMap<SocketAddr, PeerInfo>,
    offers: &'a mut HashMap<(SocketAddr, u64, u64), FileOffer>,
}

fn send_file_offer(
    transport: &UdpTransport,
    context: FileOfferContext<'_>,
    request: FileOfferRequest,
) -> Result<(u64, u64), ServiceError> {
    let FileOfferContext {
        config,
        packet_numbers,
        peers,
        offers,
    } = context;
    let FileOfferRequest {
        target,
        path,
        message,
    } = request;
    if offers.len() >= MAX_FILE_OFFERS {
        return Err(ServiceError::OperationFailed);
    }
    let peer = peers.get(&target).ok_or(ServiceError::PeerNotObserved)?;
    let metadata = std::fs::metadata(&path).map_err(|_| ServiceError::OperationFailed)?;
    if !metadata.is_file() {
        return Err(ServiceError::OperationFailed);
    }
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            ServiceError::FileTransferFailed("received offer was not found".to_owned())
        })?;
    let packet_id = packet_numbers.take()?;
    // The reference Windows client stores attachment IDs in a signed 32-bit
    // field and uses a 30-bit random base. Keep this ID in that interoperable
    // range; the UDP encoder renders it in the client's decimal legacy form.
    let file_id = (packet_numbers.take()? & 0x3fff_ffff).max(1);
    let encoding = if peer.supports_utf8 {
        TextEncoding::Utf8
    } else {
        TextEncoding::Cp932
    };
    let wire_encoding = encoding.into();
    let body = if message.is_empty() {
        Vec::new()
    } else {
        encode_text_body(&message, wire_encoding)
            .map_err(|_| ServiceError::MessageEncodingFailed)?
    };
    // The attachment filename follows the message-wide encoding option too.
    // Passing `Path::file_name().to_str().as_bytes()` directly would send
    // UTF-8 bytes to legacy CP932 peers.
    let filename = encode_text_body(file_name, wire_encoding)
        .map_err(|_| ServiceError::MessageEncodingFailed)?;
    let packet = encode_file_offer(FileOfferPacket {
        packet_number: packet_id,
        username: &config.username,
        hostname: &config.hostname,
        message: &body,
        filename: &filename,
        file_id,
        size: metadata.len(),
        modified_time: 0,
        file_attributes: 1,
        encoding: wire_encoding,
    })
    .map_err(|_| ServiceError::MessageEncodingFailed)?;
    let sent = transport
        .send_to(target, &packet)
        .map_err(|_| ServiceError::DatagramSendFailed)?;
    if sent != packet.len() {
        return Err(ServiceError::DatagramSendFailed);
    }
    offers.insert(
        (target, packet_id, file_id),
        FileOffer {
            path,
            packet_id,
            file_id,
            size: metadata.len(),
        },
    );
    Ok((packet_id, file_id))
}

fn read_and_serve_offer(
    stream: &mut std::net::TcpStream,
    source: SocketAddr,
    offers: &HashMap<(SocketAddr, u64, u64), FileOffer>,
) -> Result<u64, ipmsgsec_transport_tcp::TcpFileError> {
    let request_bytes = read_request_packet(stream)?;
    let (_, request) = parse_request_packet(&request_bytes)?;
    let offer = offers
        .iter()
        .find(|((address, packet_id, file_id), _)| {
            address.ip() == source.ip()
                && *packet_id == request.packet_id
                && *file_id == request.file_id
        })
        .map(|(_, offer)| offer)
        .ok_or_else(
            || ipmsgsec_transport_tcp::TcpFileError::RequestedOfferMismatch {
                packet_id: request.packet_id,
                file_id: request.file_id,
            },
        )?;
    let mut file = File::open(&offer.path)?;
    serve_validated_file_range(
        stream,
        source,
        offer.packet_id,
        offer.file_id,
        offer.size,
        &mut file,
        request,
    )
}

fn accept_incoming_file(
    config: &ApplicationConfig,
    packet_numbers: &mut PacketNumbers,
    offers: &HashMap<(SocketAddr, u64, u64), IncomingOffer>,
    source: SocketAddr,
    packet_id: u64,
    file_id: u64,
    destination: PathBuf,
) -> Result<PathBuf, ServiceError> {
    let offer = offers
        .iter()
        .find(|((address, offered_packet, offered_file), _)| {
            address.ip() == source.ip() && *offered_packet == packet_id && *offered_file == file_id
        })
        .map(|(_, offer)| offer)
        .ok_or(ServiceError::OperationFailed)?;
    let filename = match decode_text_body(&offer.filename, offer.encoding.into()) {
        Ok(filename) => filename,
        Err(_) if offer.encoding == TextEncoding::Cp932 => {
            // Some legacy clients send UTF-8 filenames without setting the
            // message-wide UTF-8 option. Accept that compatibility deviation
            // only after strict CP932 decoding fails; the resulting name is
            // still subjected to the same path and filename policy below.
            String::from_utf8(offer.filename.clone()).map_err(|_| {
                ServiceError::FileTransferFailed("filename is not valid UTF-8".to_owned())
            })?
        }
        Err(_) => {
            return Err(ServiceError::FileTransferFailed(
                "filename decoding failed".to_owned(),
            ));
        }
    }
    .replace("::", ":");
    if filename.is_empty()
        || filename == "."
        || filename == ".."
        || filename.contains('/')
        || filename.contains('\\')
        || filename.contains(':')
        || filename.ends_with('.')
        || filename.ends_with(' ')
        || filename.chars().any(|character| character.is_control())
    {
        return Err(ServiceError::FileTransferFailed(
            "unsafe filename".to_owned(),
        ));
    }
    fs::create_dir_all(&destination).map_err(|error| {
        ServiceError::FileTransferFailed(format!("create destination: {error}"))
    })?;
    let final_path = unique_destination_path(&destination, &filename)?;
    let temporary_path = destination.join(format!(".{file_id:x}.ipmsgsec-part"));
    if temporary_path.exists() {
        return Err(ServiceError::FileTransferFailed(
            "temporary file already exists".to_owned(),
        ));
    }
    let result = (|| {
        let request_number = packet_numbers.take()?;
        let request = encode_get_file_data_request(
            request_number,
            &config.username,
            &config.hostname,
            offer.packet_id,
            offer.file_id,
            0,
            offer.encoding.into(),
        )
        .map_err(|_| {
            ServiceError::FileTransferFailed("could not encode GETFILEDATA request".to_owned())
        })?;
        let mut stream = TcpStream::connect_timeout(
            &SocketAddr::new(source.ip(), source.port()),
            Duration::from_secs(10),
        )
        .map_err(|error| ServiceError::FileTransferFailed(format!("connect to sender: {error}")))?;
        configure_stream(&stream, Some(Duration::from_secs(30))).map_err(|error| {
            ServiceError::FileTransferFailed(format!("configure TCP stream: {error}"))
        })?;
        stream.write_all(&request).map_err(|error| {
            ServiceError::FileTransferFailed(format!("send GETFILEDATA request: {error}"))
        })?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary_path)
            .map_err(|error| {
                ServiceError::FileTransferFailed(format!("create temporary file: {error}"))
            })?;
        let mut remaining = offer.size;
        let mut received = 0_u64;
        let mut buffer = [0_u8; 16 * 1024];
        while remaining > 0 {
            let wanted = remaining.min(buffer.len() as u64) as usize;
            let count = stream.read(&mut buffer[..wanted]).map_err(|error| {
                ServiceError::FileTransferFailed(format!("read file data: {error}"))
            })?;
            if count == 0 {
                return Err(ServiceError::FileTransferFailed(format!(
                    "sender closed before declared size (received {received} of {} bytes)",
                    offer.size
                )));
            }
            file.write_all(&buffer[..count]).map_err(|error| {
                ServiceError::FileTransferFailed(format!("write temporary file: {error}"))
            })?;
            remaining -= count as u64;
            received = received.saturating_add(count as u64);
        }
        file.flush().map_err(|error| {
            ServiceError::FileTransferFailed(format!("flush temporary file: {error}"))
        })?;
        drop(file);
        fs::rename(&temporary_path, &final_path).map_err(|error| {
            ServiceError::FileTransferFailed(format!("rename downloaded file: {error}"))
        })?;
        Ok(final_path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary_path);
    }
    result
}

fn unique_destination_path(destination: &Path, filename: &str) -> Result<PathBuf, ServiceError> {
    let source = Path::new(filename);
    let stem = source
        .file_stem()
        .and_then(|value| value.to_str())
        .ok_or(ServiceError::OperationFailed)?;
    let extension = source
        .extension()
        .and_then(|value| value.to_str())
        .filter(|value| !value.is_empty())
        .map(|value| format!(".{value}"))
        .unwrap_or_default();
    let normalized_stem = stem.to_ascii_uppercase();
    let reserved = matches!(
        normalized_stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    );
    if reserved || stem.ends_with(' ') || stem.ends_with('.') {
        return Err(ServiceError::OperationFailed);
    }
    let initial = destination.join(filename);
    if !initial.exists() {
        return Ok(initial);
    }
    for index in 1..=MAX_FILENAME_COLLISION_ATTEMPTS {
        let candidate = destination.join(format!("{stem} ({index}){extension}"));
        if !candidate.exists() {
            return Ok(candidate);
        }
    }
    Err(ServiceError::OperationFailed)
}

impl PacketNumbers {
    fn new() -> Self {
        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX - 1))
            .unwrap_or(1);
        Self { next: seed }
    }

    fn take(&mut self) -> Result<u64, ServiceError> {
        let current = self.next;
        self.next = current
            .checked_add(1)
            .ok_or(ServiceError::OperationFailed)?;
        Ok(current)
    }
}

fn emit(events: &SyncSender<SessionEvent>, event: SessionEvent, dropped: &mut u64) {
    if *dropped > 0 {
        match events.try_send(SessionEvent::EventsDropped { count: *dropped }) {
            Ok(()) => *dropped = 0,
            Err(TrySendError::Full(_)) => {
                *dropped = dropped.saturating_add(1);
                return;
            }
            Err(TrySendError::Disconnected(_)) => return,
        }
    }
    match events.try_send(event) {
        Ok(()) => {}
        Err(TrySendError::Full(_)) => *dropped = dropped.saturating_add(1),
        Err(TrySendError::Disconnected(_)) => {}
    }
}

fn send_entry(
    transport: &UdpTransport,
    targets: &[SocketAddr],
    username: &[u8],
    hostname: &[u8],
    packet_numbers: &mut PacketNumbers,
    events: &SyncSender<SessionEvent>,
    dropped: &mut u64,
) -> Result<(), ServiceError> {
    let packet_number = packet_numbers.take()?;
    let packet = encode_broadcast_entry(packet_number, username, hostname)
        .map_err(|_| ServiceError::OperationFailed)?;
    let mut failed = false;
    for target in targets {
        if let Err(error) = transport.send_to(*target, &packet) {
            failed = true;
            emit(
                events,
                SessionEvent::TransportError {
                    message: format!("could not send BR_ENTRY to {target}: {error}"),
                },
                dropped,
            );
        }
    }
    if failed {
        Err(ServiceError::DatagramSendFailed)
    } else {
        Ok(())
    }
}

struct LocalIdentity<'a> {
    username: &'a [u8],
    hostname: &'a [u8],
}

struct EventSink<'a> {
    events: &'a SyncSender<SessionEvent>,
    dropped: &'a mut u64,
}

fn send_presence(
    transport: &UdpTransport,
    targets: &[SocketAddr],
    identity: LocalIdentity<'_>,
    is_absent: bool,
    packet_numbers: &mut PacketNumbers,
    sink: EventSink<'_>,
) -> Result<(), ServiceError> {
    let LocalIdentity { username, hostname } = identity;
    let EventSink { events, dropped } = sink;
    let packet_number = packet_numbers.take()?;
    let packet = encode_broadcast_absence(packet_number, username, hostname, is_absent, &[])
        .map_err(|_| ServiceError::OperationFailed)?;
    let mut failed = false;
    for target in targets {
        if let Err(error) = transport.send_to(*target, &packet) {
            failed = true;
            emit(
                events,
                SessionEvent::TransportError {
                    message: format!("could not send BR_ABSENCE to {target}: {error}"),
                },
                dropped,
            );
        }
    }
    if failed {
        Err(ServiceError::DatagramSendFailed)
    } else {
        Ok(())
    }
}

fn run_worker(
    config: ApplicationConfig,
    mut transport: UdpTransport,
    file_listener: TcpListener,
    commands: Receiver<WorkerCommand>,
    events: SyncSender<SessionEvent>,
) {
    let mut dropped_events = 0_u64;
    let mut packet_numbers = PacketNumbers::new();
    let started = Instant::now();
    let mut session = ApplicationSession::new();
    let mut is_absent = false;
    let mut peers: HashMap<SocketAddr, PeerInfo> = HashMap::new();
    let mut offers: HashMap<(SocketAddr, u64, u64), FileOffer> = HashMap::new();
    let mut incoming_offers: HashMap<(SocketAddr, u64, u64), IncomingOffer> = HashMap::new();
    let mut read_notifications: Vec<(SocketAddr, u64)> = Vec::new();
    let mut pending_read_notifications: Vec<(SocketAddr, u64)> = Vec::new();
    let mut buffer = [0_u8; RECEIVE_BUFFER_SIZE];

    emit(
        &events,
        SessionEvent::Started {
            local_address: transport.local_addr().unwrap_or(config.bind_address),
        },
        &mut dropped_events,
    );
    let _ = send_entry(
        &transport,
        &config.announce_to,
        &config.username,
        &config.hostname,
        &mut packet_numbers,
        &events,
        &mut dropped_events,
    );

    let mut running = true;
    while running {
        loop {
            match commands.try_recv() {
                Ok(WorkerCommand::Discover(reply)) => {
                    let result = send_entry(
                        &transport,
                        &config.announce_to,
                        &config.username,
                        &config.hostname,
                        &mut packet_numbers,
                        &events,
                        &mut dropped_events,
                    );
                    let _ = reply.send(result);
                }
                Ok(WorkerCommand::SetPresence {
                    is_absent: requested,
                    reply,
                }) => {
                    let result = send_presence(
                        &transport,
                        &config.announce_to,
                        LocalIdentity {
                            username: &config.username,
                            hostname: &config.hostname,
                        },
                        requested,
                        &mut packet_numbers,
                        EventSink {
                            events: &events,
                            dropped: &mut dropped_events,
                        },
                    );
                    if result.is_ok() {
                        is_absent = requested;
                    }
                    let _ = reply.send(result);
                }
                Ok(WorkerCommand::SendMessage {
                    target,
                    text,
                    reply,
                }) => {
                    let result = match peers.get(&target) {
                        None => Err(ServiceError::PeerNotObserved),
                        Some(peer) => {
                            match packet_numbers.take().and_then(|number| {
                                encode_message_for_peer_with_read_check(
                                    number,
                                    &config.username,
                                    &config.hostname,
                                    &text,
                                    peer.supports_utf8,
                                )
                                .map(|encoded| (number, encoded))
                                .map_err(|_| ServiceError::MessageEncodingFailed)
                            }) {
                                Ok((number, encoded)) => {
                                    match transport.send_to(target, &encoded.bytes) {
                                        Ok(sent) if sent == encoded.bytes.len() => {
                                            if pending_read_notifications.len()
                                                >= MAX_READ_NOTIFICATIONS
                                            {
                                                pending_read_notifications.remove(0);
                                            }
                                            pending_read_notifications.push((target, number));
                                            emit(
                                                &events,
                                                SessionEvent::MessageSubmitted {
                                                    target,
                                                    encoding: encoded.encoding,
                                                },
                                                &mut dropped_events,
                                            );
                                            Ok(encoded.encoding)
                                        }
                                        _ => Err(ServiceError::DatagramSendFailed),
                                    }
                                }
                                Err(error) => Err(error),
                            }
                        }
                    };
                    let _ = reply.send(result);
                }
                Ok(WorkerCommand::MarkMessageRead {
                    target,
                    packet_id,
                    reply,
                }) => {
                    if read_notifications.contains(&(target, packet_id)) {
                        let _ = reply.send(Ok(()));
                        continue;
                    }
                    let result = packet_numbers.take().and_then(|number| {
                        let packet = encode_read_message(
                            number,
                            &config.username,
                            &config.hostname,
                            packet_id,
                        )
                        .map_err(|_| ServiceError::OperationFailed)?;
                        let sent = transport
                            .send_to(target, &packet)
                            .map_err(|_| ServiceError::DatagramSendFailed)?;
                        if sent != packet.len() {
                            return Err(ServiceError::DatagramSendFailed);
                        }
                        Ok(())
                    });
                    if result.is_ok() {
                        if read_notifications.len() >= MAX_READ_NOTIFICATIONS {
                            read_notifications.remove(0);
                        }
                        read_notifications.push((target, packet_id));
                    }
                    let _ = reply.send(result);
                }
                Ok(WorkerCommand::SendFile {
                    target,
                    path,
                    message,
                    reply,
                }) => {
                    let result = send_file_offer(
                        &transport,
                        FileOfferContext {
                            config: &config,
                            packet_numbers: &mut packet_numbers,
                            peers: &peers,
                            offers: &mut offers,
                        },
                        FileOfferRequest {
                            target,
                            path,
                            message,
                        },
                    );
                    let result = result.map(|(packet_id, file_id)| {
                        emit(
                            &events,
                            SessionEvent::FileOfferSent {
                                target,
                                packet_id,
                                file_id,
                            },
                            &mut dropped_events,
                        );
                    });
                    let _ = reply.send(result);
                }
                Ok(WorkerCommand::AcceptFile {
                    source,
                    packet_id,
                    file_id,
                    destination,
                    reply,
                }) => {
                    let result = accept_incoming_file(
                        &config,
                        &mut packet_numbers,
                        &incoming_offers,
                        source,
                        packet_id,
                        file_id,
                        destination,
                    );
                    let _ = reply.send(result);
                }
                Ok(WorkerCommand::Snapshot(reply)) => {
                    let snapshot = SessionSnapshot {
                        running: true,
                        is_absent,
                        peers: peers
                            .iter()
                            .filter_map(|(address, observed)| {
                                session
                                    .peers()
                                    .into_iter()
                                    .find(|peer| peer.identity == observed.identity)
                                    .map(|peer| PeerEndpoint {
                                        address: *address,
                                        peer,
                                    })
                            })
                            .collect(),
                    };
                    let _ = reply.send(snapshot);
                }
                Ok(WorkerCommand::Stop) => {
                    running = false;
                    break;
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    running = false;
                    break;
                }
            }
        }

        match file_listener.accept() {
            Ok((mut stream, source)) => {
                let _ = configure_stream(&stream, Some(Duration::from_secs(10)));
                let request_result = read_and_serve_offer(&mut stream, source, &offers);
                if let Err(error) = request_result {
                    emit(
                        &events,
                        SessionEvent::TransportError {
                            message: format!("file transfer from {source} failed: {error}"),
                        },
                        &mut dropped_events,
                    );
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(error) => emit(
                &events,
                SessionEvent::TransportError {
                    message: format!("file listener failed: {error}"),
                },
                &mut dropped_events,
            ),
        }
        if !running {
            break;
        }

        match transport.recv_from(&mut buffer) {
            Ok(received) => {
                let source = received.source();
                let observed_at = started.elapsed().as_millis().min(u64::MAX as u128) as u64;
                match session.handle_datagram(&received, observed_at) {
                    Ok(update) => {
                        match &update.event {
                            AppEvent::PeerJoined { peer, .. } => {
                                peers.retain(|_, existing| existing.identity != peer.identity);
                                peers.insert(source, peer.clone());
                            }
                            AppEvent::PeerDeparted { peer, .. } => {
                                peers.retain(|_, existing| existing.identity != *peer);
                            }
                            AppEvent::AbsenceInfoRequested { .. } => {
                                let body = if is_absent {
                                    config.absence_notice.as_slice()
                                } else {
                                    b"Not absence mode"
                                };
                                match packet_numbers.take().and_then(|number| {
                                    encode_send_absence_info(
                                        number,
                                        &config.username,
                                        &config.hostname,
                                        body,
                                    )
                                    .map_err(|_| ServiceError::OperationFailed)
                                }) {
                                    Ok(packet) => match transport.send_to(source, &packet) {
                                        Ok(sent) if sent == packet.len() => {}
                                        Ok(_) | Err(_) => emit(
                                            &events,
                                            SessionEvent::TransportError {
                                                message: format!(
                                                    "could not send SENDABSENCEINFO to {source}"
                                                ),
                                            },
                                            &mut dropped_events,
                                        ),
                                    },
                                    Err(error) => emit(
                                        &events,
                                        SessionEvent::TransportError {
                                            message: error.to_string(),
                                        },
                                        &mut dropped_events,
                                    ),
                                }
                            }
                            AppEvent::MessageRead { .. } => {}
                            AppEvent::MessageReceived { .. }
                            | AppEvent::FileOfferReceived { .. } => {
                                if let AppEvent::FileOfferReceived {
                                    packet_id,
                                    encoding,
                                    attachments,
                                    ..
                                } = &update.event
                                {
                                    for attachment in attachments {
                                        incoming_offers.insert(
                                            (source, *packet_id, attachment.file_id),
                                            IncomingOffer {
                                                packet_id: *packet_id,
                                                file_id: attachment.file_id,
                                                filename: attachment.filename.clone(),
                                                size: attachment.size,
                                                encoding: (*encoding).into(),
                                            },
                                        );
                                    }
                                }
                            }
                        }

                        if let Some(action) = update.response_action {
                            match packet_numbers.take() {
                                Ok(number) => {
                                    if let Err(error) = transport.send_action(
                                        &received,
                                        action,
                                        number,
                                        &config.username,
                                        &config.hostname,
                                    ) {
                                        emit(
                                            &events,
                                            SessionEvent::TransportError {
                                                message: error.to_string(),
                                            },
                                            &mut dropped_events,
                                        );
                                    }
                                }
                                Err(error) => emit(
                                    &events,
                                    SessionEvent::TransportError {
                                        message: error.to_string(),
                                    },
                                    &mut dropped_events,
                                ),
                            }
                        }
                        let emit_event = match &update.event {
                            AppEvent::MessageRead { packet_id, .. } => pending_read_notifications
                                .iter()
                                .position(|(target, pending)| {
                                    *target == source && *pending == *packet_id
                                })
                                .map(|index| {
                                    pending_read_notifications.remove(index);
                                    true
                                })
                                .unwrap_or(false),
                            _ => true,
                        };
                        if emit_event {
                            emit(
                                &events,
                                SessionEvent::Protocol {
                                    source,
                                    event: update.event,
                                },
                                &mut dropped_events,
                            );
                        }
                    }
                    Err(error) => emit(
                        &events,
                        SessionEvent::TransportError {
                            message: format!("ignored datagram from {source}: {error}"),
                        },
                        &mut dropped_events,
                    ),
                }
            }
            Err(ReceiveError::Io(error))
                if error.kind() == std::io::ErrorKind::WouldBlock
                    || error.kind() == std::io::ErrorKind::TimedOut => {}
            Err(error) => emit(
                &events,
                SessionEvent::TransportError {
                    message: error.to_string(),
                },
                &mut dropped_events,
            ),
        }
    }

    let exit_number = packet_numbers.take();
    if let Ok(number) = exit_number
        && let Ok(packet) = encode_broadcast_exit(number, &config.username, &config.hostname)
    {
        for target in &config.announce_to {
            if let Err(error) = transport.send_to(*target, &packet) {
                emit(
                    &events,
                    SessionEvent::TransportError {
                        message: format!("could not send BR_EXIT to {target}: {error}"),
                    },
                    &mut dropped_events,
                );
            }
        }
    }
    emit(&events, SessionEvent::Stopped, &mut dropped_events);
}

#[cfg(test)]
mod tests {
    use super::*;
    use ipmsgsec_protocol_core::{CommandKind, IPMSG_ABSENCEOPT, IPMSG_CAPUTF8OPT, parse_packet};
    use std::net::UdpSocket;

    fn config() -> ApplicationConfig {
        let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
        let target = receiver.local_addr().unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        let bind = sender.local_addr().unwrap();
        drop(receiver);
        drop(sender);
        ApplicationConfig::new(bind, vec![target], b"worker".to_vec(), b"loopback".to_vec())
    }

    #[test]
    fn command_queue_full_is_reported_without_growing_the_queue() {
        let (commands, _receiver) = mpsc::sync_channel(1);
        let handle = ApplicationHandle { commands };
        handle.try_send(WorkerCommand::Stop).unwrap();
        assert_eq!(handle.discover(), Err(ServiceError::CommandQueueFull));
    }

    #[test]
    fn event_queue_overflow_is_counted_and_reported_after_capacity_returns() {
        let (events, receiver) = mpsc::sync_channel(1);
        let mut dropped = 0;

        emit(
            &events,
            SessionEvent::Started {
                local_address: "127.0.0.1:2425".parse().unwrap(),
            },
            &mut dropped,
        );
        emit(&events, SessionEvent::Stopped, &mut dropped);
        assert_eq!(dropped, 1);

        assert!(matches!(
            receiver.try_recv(),
            Ok(SessionEvent::Started { .. })
        ));
        emit(&events, SessionEvent::Stopped, &mut dropped);
        assert!(matches!(
            receiver.try_recv(),
            Ok(SessionEvent::EventsDropped { count: 1 })
        ));
    }

    #[test]
    fn rejects_zero_or_excessive_queue_capacities() {
        let mut config = config();
        config.command_queue_capacity = 0;
        assert_eq!(
            ApplicationService::start(config).err(),
            Some(ServiceError::InvalidQueueCapacity)
        );
    }

    #[test]
    fn starts_and_stops_worker_and_emits_lifecycle_events() {
        let config = config();
        let receiver = UdpSocket::bind(config.announce_to[0]).unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let service = ApplicationService::start(config.clone()).unwrap();
        assert_eq!(service.local_address().ip(), config.bind_address.ip());
        let snapshot = service.snapshot().unwrap();
        assert!(snapshot.running);
        assert!(snapshot.peers.is_empty());
        assert_eq!(
            service
                .handle()
                .send_message(config.announce_to[0], "not yet observed"),
            Err(ServiceError::PeerNotObserved)
        );
        assert!(matches!(
            service.recv_event_timeout(Duration::from_secs(1)),
            Ok(SessionEvent::Started { .. })
        ));
        service.shutdown().unwrap();
        // BR_ENTRY/BR_EXIT are sent to the configured target; receiving them
        // proves the worker owned the socket and completed graceful shutdown.
        let mut buffer = [0_u8; 1024];
        let (length, _) = receiver.recv_from(&mut buffer).unwrap();
        assert!(buffer[..length].starts_with(b"1:"));
        let (length, _) = receiver.recv_from(&mut buffer).unwrap();
        assert!(buffer[..length].starts_with(b"1:"));
    }

    #[test]
    fn set_presence_broadcasts_absence_and_updates_snapshot_only_after_send() {
        let config = config();
        let receiver = UdpSocket::bind(config.announce_to[0]).unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let service = ApplicationService::start(config.clone()).unwrap();
        let mut buffer = [0_u8; 1024];
        let _ = receiver.recv_from(&mut buffer).unwrap();
        assert!(!service.snapshot().unwrap().is_absent);

        service.handle().set_presence(true).unwrap();
        let (length, _) = receiver.recv_from(&mut buffer).unwrap();
        let packet = parse_packet(&buffer[..length]).unwrap();
        assert_eq!(packet.command, CommandKind::BroadcastAbsence);
        assert_eq!(packet.option_flags, IPMSG_CAPUTF8OPT | IPMSG_ABSENCEOPT);
        assert!(service.snapshot().unwrap().is_absent);

        service.handle().set_presence(false).unwrap();
        let (length, _) = receiver.recv_from(&mut buffer).unwrap();
        let packet = parse_packet(&buffer[..length]).unwrap();
        assert_eq!(packet.option_flags, IPMSG_CAPUTF8OPT);
        assert!(!service.snapshot().unwrap().is_absent);
        service.shutdown().unwrap();
    }
}
