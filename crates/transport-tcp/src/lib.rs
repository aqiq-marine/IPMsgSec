//! Unverified TCP boundary for single-file IP Messenger transfers.
//!
//! The request is a NUL-terminated common IPMSG packet. This adapter bounds
//! that framing, delegates packet semantics to protocol-core, and streams only
//! the validated range from a caller-provided reader. It does not discover
//! paths or open files itself.

use std::io::{self, Read, Seek, SeekFrom, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

use ipmsgsec_protocol_core::{
    FileDataRequest, IPMSG_UTF8OPT, MAX_PACKET_SIZE, MessageEncoding, Packet, ProtocolError,
    classify_file_data_request, parse_packet,
};

pub const IPMSG_TCP_PORT: u16 = 2425;
pub const MAX_TCP_REQUEST_BYTES: usize = MAX_PACKET_SIZE;
pub const STREAM_BUFFER_SIZE: usize = 16 * 1024;

pub fn encode_get_file_data_request(
    packet_number: u64,
    username: &[u8],
    hostname: &[u8],
    offer_packet_id: u64,
    file_id: u64,
    offset: u64,
    encoding: MessageEncoding,
) -> Result<Vec<u8>, TcpFileError> {
    if username.is_empty()
        || hostname.is_empty()
        || username.len() > 64
        || hostname.len() > 64
        || username.contains(&b':')
        || hostname.contains(&b':')
    {
        return Err(TcpFileError::OfferMismatch);
    }
    let packet = format!(
        "1:{packet_number}:{user}:{host}:{command}:{offer_packet_id:x}:{file_id:x}:{offset:x}:\0",
        user = String::from_utf8_lossy(username),
        host = String::from_utf8_lossy(hostname),
        command = 96_u32
            | match encoding {
                MessageEncoding::Utf8 => IPMSG_UTF8OPT,
                MessageEncoding::Cp932 => 0,
            },
    );
    if packet.len() > MAX_TCP_REQUEST_BYTES {
        return Err(TcpFileError::RequestTooLarge);
    }
    Ok(packet.into_bytes())
}

#[derive(Debug)]
pub enum TcpFileError {
    Io(io::Error),
    RequestTooLarge,
    MissingTerminator,
    Parse(ipmsgsec_protocol_core::ParseError),
    Protocol(ProtocolError),
    InvalidRequestData(String),
    PeerMismatch {
        expected: SocketAddr,
        actual: SocketAddr,
    },
    OfferMismatch,
    RequestedOfferMismatch {
        packet_id: u64,
        file_id: u64,
    },
    InvalidOffset,
    ShortRead {
        expected: u64,
        actual: u64,
    },
    ShortWrite {
        expected: usize,
        actual: usize,
    },
}

impl std::fmt::Display for TcpFileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "TCP file transfer I/O failed: {error}"),
            Self::RequestTooLarge => write!(f, "TCP request exceeds the bounded packet limit"),
            Self::MissingTerminator => write!(f, "TCP request has no NUL terminator"),
            Self::Parse(_) => write!(f, "TCP request packet is malformed"),
            Self::Protocol(error) => write!(f, "TCP request uses unsupported semantics: {error:?}"),
            Self::InvalidRequestData(data) => {
                write!(f, "TCP request additional data is malformed (hex: {data})")
            }
            Self::PeerMismatch { expected, actual } => {
                write!(
                    f,
                    "TCP peer mismatch: expected {expected}, received {actual}"
                )
            }
            Self::OfferMismatch => write!(f, "TCP request does not match the offered file"),
            Self::RequestedOfferMismatch { packet_id, file_id } => write!(
                f,
                "TCP request does not match the offered file (requested packet_id={packet_id:x}, file_id={file_id:x})"
            ),
            Self::InvalidOffset => write!(f, "TCP file offset is outside the offered file"),
            Self::ShortRead { expected, actual } => {
                write!(
                    f,
                    "file changed during transfer: expected {expected} bytes, read {actual}"
                )
            }
            Self::ShortWrite { expected, actual } => {
                write!(f, "short TCP write: expected {expected}, wrote {actual}")
            }
        }
    }
}

impl std::error::Error for TcpFileError {}

impl From<io::Error> for TcpFileError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Read exactly one bounded NUL-terminated IPMSG packet from a TCP stream.
pub fn read_request_packet(stream: &mut TcpStream) -> Result<Vec<u8>, TcpFileError> {
    let mut packet = Vec::with_capacity(128);
    let mut byte = [0_u8; 1];
    loop {
        let read = stream.read(&mut byte)?;
        if read == 0 {
            return Err(TcpFileError::MissingTerminator);
        }
        if byte[0] == 0 {
            return Ok(packet);
        }
        if packet.len() >= MAX_TCP_REQUEST_BYTES {
            return Err(TcpFileError::RequestTooLarge);
        }
        packet.push(byte[0]);
    }
}

pub fn parse_request_packet<'a>(
    bytes: &'a [u8],
) -> Result<(Packet<'a>, FileDataRequest), TcpFileError> {
    let packet = parse_packet(bytes).map_err(TcpFileError::Parse)?;
    let (_, request) = match classify_file_data_request(&packet) {
        Ok(value) => value,
        Err(ProtocolError::InvalidFileDataRequest) => {
            let data = packet
                .additional_data
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            return Err(TcpFileError::InvalidRequestData(data));
        }
        Err(error) => return Err(TcpFileError::Protocol(error)),
    };
    Ok((packet, request))
}

/// Serve one validated file range on an already accepted TCP connection.
pub fn serve_file_range<R: Read + Seek>(
    stream: &mut TcpStream,
    expected_peer: SocketAddr,
    expected_packet_id: u64,
    expected_file_id: u64,
    file_size: u64,
    reader: &mut R,
) -> Result<u64, TcpFileError> {
    let actual_peer = stream.peer_addr()?;
    if actual_peer != expected_peer {
        return Err(TcpFileError::PeerMismatch {
            expected: expected_peer,
            actual: actual_peer,
        });
    }
    let request_bytes = read_request_packet(stream)?;
    let (_, request) = parse_request_packet(&request_bytes)?;
    serve_validated_file_range(
        stream,
        expected_peer,
        expected_packet_id,
        expected_file_id,
        file_size,
        reader,
        request,
    )
}

pub fn serve_validated_file_range<R: Read + Seek>(
    stream: &mut TcpStream,
    expected_peer: SocketAddr,
    expected_packet_id: u64,
    expected_file_id: u64,
    file_size: u64,
    reader: &mut R,
    request: FileDataRequest,
) -> Result<u64, TcpFileError> {
    let actual_peer = stream.peer_addr()?;
    if actual_peer != expected_peer {
        return Err(TcpFileError::PeerMismatch {
            expected: expected_peer,
            actual: actual_peer,
        });
    }
    if request.packet_id != expected_packet_id || request.file_id != expected_file_id {
        return Err(TcpFileError::OfferMismatch);
    }
    if request.offset > file_size {
        return Err(TcpFileError::InvalidOffset);
    }
    reader.seek(SeekFrom::Start(request.offset))?;
    let expected = file_size - request.offset;
    let mut remaining = expected;
    let mut buffer = [0_u8; STREAM_BUFFER_SIZE];
    let mut sent = 0_u64;
    while remaining > 0 {
        let wanted = remaining.min(buffer.len() as u64) as usize;
        let count = reader.read(&mut buffer[..wanted])?;
        if count == 0 {
            return Err(TcpFileError::ShortRead {
                expected,
                actual: sent,
            });
        }
        stream.write_all(&buffer[..count])?;
        sent = sent.saturating_add(count as u64);
        remaining -= count as u64;
    }
    stream.shutdown(std::net::Shutdown::Write)?;
    Ok(sent)
}

/// Bind the conventional TCP port; callers still choose the interface/address.
pub fn bind(address: SocketAddr) -> Result<TcpListener, TcpFileError> {
    Ok(TcpListener::bind(address)?)
}

pub fn configure_stream(stream: &TcpStream, timeout: Option<Duration>) -> Result<(), TcpFileError> {
    stream.set_read_timeout(timeout)?;
    stream.set_write_timeout(timeout)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn loopback_serves_only_the_requested_range() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let expected_peer = address;
        let sender = thread::spawn(move || {
            let (mut stream, peer) = listener.accept().unwrap();
            assert_eq!(peer.ip(), expected_peer.ip());
            serve_file_range(
                &mut stream,
                peer,
                0x2,
                0x10,
                11,
                &mut Cursor::new(b"hello world".to_vec()),
            )
            .unwrap()
        });
        let mut receiver = TcpStream::connect(address).unwrap();
        receiver.write_all(b"1:9:alice:pc:96:2:10:6\0").unwrap();
        let mut body = Vec::new();
        receiver.read_to_end(&mut body).unwrap();
        assert_eq!(body, b"world");
        assert_eq!(sender.join().unwrap(), 5);
    }

    #[test]
    fn rejects_a_request_without_nul_termination() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let sender = thread::spawn(move || {
            let (mut stream, peer) = listener.accept().unwrap();
            serve_file_range(
                &mut stream,
                peer,
                2,
                0x10,
                3,
                &mut Cursor::new(b"abc".to_vec()),
            )
        });
        let mut receiver = TcpStream::connect(address).unwrap();
        receiver.write_all(b"1:9:alice:pc:96:2:10:0").unwrap();
        receiver.shutdown(std::net::Shutdown::Write).unwrap();
        assert!(matches!(
            sender.join().unwrap(),
            Err(TcpFileError::MissingTerminator)
        ));
    }
}
