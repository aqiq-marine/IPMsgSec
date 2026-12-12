//! Bounded parser for an IP Messenger TCP file-data request.
//!
//! The TCP adapter owns connection I/O. This module only validates the
//! request extension `packetID:fileID:offset`, with all values in hex.

use vstd::prelude::*;

verus! {

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileDataRequest {
    pub packet_id: u64,
    pub file_id: u64,
    pub offset: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FileRequestParseError {
    Empty,
    MissingField,
    ExtraField,
    InvalidHex,
    NumericOverflow,
}

const MAX_FILE_REQUEST_BYTES: usize = 64;

fn parse_hex(bytes: &[u8]) -> Result<u64, FileRequestParseError> {
    if bytes.is_empty() {
        return Err(FileRequestParseError::MissingField);
    }
    let mut value = 0u64;
    let mut index = 0usize;
    while index < bytes.len()
        invariant index <= bytes.len(),
        decreases bytes.len() - index,
    {
        let digit = match bytes[index] {
            b'0'..=b'9' => bytes[index] - b'0',
            b'a'..=b'f' => bytes[index] - b'a' + 10,
            b'A'..=b'F' => bytes[index] - b'A' + 10,
            _ => return Err(FileRequestParseError::InvalidHex),
        } as u64;
        if value > (u64::MAX - digit) / 16 {
            return Err(FileRequestParseError::NumericOverflow);
        }
        value = value * 16 + digit;
        index += 1;
    }
    Ok(value)
}

pub fn parse_file_data_request(
    bytes: &[u8],
) -> Result<FileDataRequest, FileRequestParseError> {
    if bytes.is_empty() {
        return Err(FileRequestParseError::Empty);
    }
    if bytes.len() > MAX_FILE_REQUEST_BYTES {
        return Err(FileRequestParseError::ExtraField);
    }
    let first = match bytes.iter().position(|byte| *byte == b':') {
        Some(index) => index,
        None => return Err(FileRequestParseError::MissingField),
    };
    let second_relative = match bytes[first + 1..].iter().position(|byte| *byte == b':') {
        Some(index) => index,
        None => return Err(FileRequestParseError::MissingField),
    };
    let second = first + 1 + second_relative;
    let offset_end = if bytes.ends_with(b":") {
        bytes.len() - 1
    } else {
        bytes.len()
    };
    if offset_end <= second + 1 {
        return Err(FileRequestParseError::ExtraField);
    }
    if bytes[second + 1..offset_end].contains(&b':') {
        return Err(FileRequestParseError::ExtraField);
    }
    Ok(FileDataRequest {
        packet_id: parse_hex(&bytes[..first])?,
        file_id: parse_hex(&bytes[first + 1..second])?,
        offset: parse_hex(&bytes[second + 1..offset_end])?,
    })
}

} // verus!

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hex_file_data_request() {
        assert_eq!(
            parse_file_data_request(b"a:10:ff").unwrap(),
            FileDataRequest {
                packet_id: 0xa,
                file_id: 0x10,
                offset: 0xff
            }
        );
    }

    #[test]
    fn accepts_uppercase_hex() {
        assert_eq!(parse_file_data_request(b"AB:CD:EF").unwrap().offset, 0xef);
    }

    #[test]
    fn accepts_the_legacy_trailing_field_separator() {
        assert_eq!(parse_file_data_request(b"AB:CD:EF:").unwrap().offset, 0xef);
    }

    #[test]
    fn rejects_empty_missing_and_extra_fields() {
        for input in [
            b"".as_slice(),
            b"1".as_slice(),
            b"1:2".as_slice(),
            b"1:2:3:4",
            b"1:2:3::",
        ] {
            assert!(
                parse_file_data_request(input).is_err(),
                "accepted {input:?}"
            );
        }
    }

    #[test]
    fn rejects_invalid_hex_and_overflow() {
        assert_eq!(
            parse_file_data_request(b"x:2:3"),
            Err(FileRequestParseError::InvalidHex)
        );
        assert_eq!(
            parse_file_data_request(b"10000000000000000:2:3"),
            Err(FileRequestParseError::NumericOverflow)
        );
    }

    #[test]
    fn rejects_truncation_at_each_structural_boundary() {
        for input in [
            b"a".as_slice(),
            b"a:".as_slice(),
            b"a:10".as_slice(),
            b"a:10:".as_slice(),
        ] {
            assert!(
                parse_file_data_request(input).is_err(),
                "accepted {input:?}"
            );
        }
    }
}
