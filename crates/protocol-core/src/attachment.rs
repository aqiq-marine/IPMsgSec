//! Bounded parsing of the first IP Messenger file-attachment offer subset.
//!
//! This module only parses borrowed wire bytes. It does not access files,
//! decode paths, allocate from packet data, or perform I/O.

use vstd::prelude::*;

verus! {

pub const MAX_ATTACHMENT_FILENAME_BYTES: usize = 255;
pub const MAX_ATTACHMENT_COUNT: usize = 1;
pub const IPMSG_FILE_REGULAR: u32 = 0x0000_0001;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Attachment<'a> {
    pub file_id: u64,
    /// The wire filename. `::` escaping is preserved for the outer layer.
    pub filename: &'a [u8],
    pub size: u64,
    pub modified_time: u64,
    pub attributes: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AttachmentOffer<'a> {
    pub message: &'a [u8],
    pub attachment: Attachment<'a>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttachmentParseError {
    MissingMessage,
    MissingField,
    EmptyField,
    InvalidHex,
    NumericOverflow,
    FilenameTooLong,
    InvalidFilenameEscape,
    UnsupportedFileKind,
    UnsupportedExtension,
    MultipleAttachments,
}

fn parse_hex(bytes: &[u8]) -> Result<u64, AttachmentParseError> {
    if bytes.is_empty() {
        return Err(AttachmentParseError::EmptyField);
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
            _ => return Err(AttachmentParseError::InvalidHex),
        } as u64;
        if value > (u64::MAX - digit) / 16 {
            return Err(AttachmentParseError::NumericOverflow);
        }
        value = value * 16 + digit;
        index += 1;
    }
    Ok(value)
}

fn next_field<'a>(bytes: &'a [u8], start: &mut usize, filename: bool)
    -> Result<&'a [u8], AttachmentParseError>
{
    let field_start = *start;
    if field_start > bytes.len() {
        return Err(AttachmentParseError::MissingField);
    }
    let mut index = field_start;
    while index < bytes.len()
        invariant
            field_start <= index,
            index <= bytes.len(),
        decreases bytes.len() - index,
    {
        if bytes[index] == b':' {
            if filename && index + 1 < bytes.len() && bytes[index + 1] == b':' {
                index += 2;
                continue;
            }
            let field = &bytes[field_start..index];
            if field.is_empty() {
                return Err(AttachmentParseError::EmptyField);
            }
            *start = index + 1;
            return Ok(field);
        }
        index += 1;
    }
    Err(AttachmentParseError::MissingField)
}

pub fn parse_attachment_offer<'a>(
    bytes: &'a [u8],
) -> Result<AttachmentOffer<'a>, AttachmentParseError> {
    let mut nul = 0usize;
    while nul < bytes.len()
        invariant nul <= bytes.len(),
        decreases bytes.len() - nul,
    {
        if bytes[nul] == 0 {
            break;
        }
        nul += 1;
    }
    if nul == bytes.len() {
        return Err(AttachmentParseError::MissingMessage);
    }
    assert(nul < bytes.len());
    let message = &bytes[..nul];
    let metadata_start = nul + 1;
    assert(metadata_start <= bytes.len());
    let metadata_with_separator = &bytes[metadata_start..];
    let metadata = if let Some(separator) = metadata_with_separator
        .iter()
        .position(|byte| *byte == b'\x07')
    {
        if separator + 1 != metadata_with_separator.len() {
            return Err(AttachmentParseError::MultipleAttachments);
        }
        &metadata_with_separator[..separator]
    } else {
        metadata_with_separator
    };
    if metadata.is_empty() {
        return Err(AttachmentParseError::MissingField);
    }
    if metadata.contains(&b'\x07') {
        return Err(AttachmentParseError::MultipleAttachments);
    }

    let mut cursor = 0usize;
    let file_id = parse_hex(next_field(metadata, &mut cursor, false)?)?;
    let filename = next_field(metadata, &mut cursor, true)?;
    if filename.len() > MAX_ATTACHMENT_FILENAME_BYTES {
        return Err(AttachmentParseError::FilenameTooLong);
    }
    let mut escape_index = 0usize;
    while escape_index < filename.len()
        invariant escape_index <= filename.len(),
        decreases filename.len() - escape_index,
    {
        if filename[escape_index] == b':' {
            if escape_index + 1 >= filename.len() || filename[escape_index + 1] != b':' {
                return Err(AttachmentParseError::InvalidFilenameEscape);
            }
            escape_index += 2;
        } else {
            escape_index += 1;
        }
    }
    let size = parse_hex(next_field(metadata, &mut cursor, false)?)?;
    let modified_time = parse_hex(next_field(metadata, &mut cursor, false)?)?;
    let attributes = parse_hex(next_field(metadata, &mut cursor, false)?)?;
    if attributes > u32::MAX as u64 {
        return Err(AttachmentParseError::NumericOverflow);
    }
    if attributes as u32 & 0xff != IPMSG_FILE_REGULAR {
        return Err(AttachmentParseError::UnsupportedFileKind);
    }
    if cursor != metadata.len() {
        return Err(AttachmentParseError::UnsupportedExtension);
    }
    Ok(AttachmentOffer {
        message,
        attachment: Attachment {
            file_id,
            filename,
            size,
            modified_time,
            attributes: attributes as u32,
        },
    })
}

} // verus!

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_one_regular_attachment() {
        let offer = parse_attachment_offer(b"hello\x002:report::2026.txt:10:5:1:").unwrap();
        assert_eq!(offer.message, b"hello");
        assert_eq!(offer.attachment.file_id, 2);
        assert_eq!(offer.attachment.filename, b"report::2026.txt");
        assert_eq!(offer.attachment.size, 0x10);
        assert_eq!(offer.attachment.modified_time, 5);
        assert_eq!(offer.attachment.attributes, 1);
    }

    #[test]
    fn accepts_an_attachment_without_a_message_body() {
        let offer = parse_attachment_offer(b"\x001:report.txt:10:5:1:\x07").unwrap();
        assert!(offer.message.is_empty());
        assert_eq!(offer.attachment.filename, b"report.txt");
        assert_eq!(offer.attachment.size, 0x10);
    }

    #[test]
    fn rejects_missing_nul_and_multiple_files() {
        assert_eq!(
            parse_attachment_offer(b"hello:1:a:1:1:1:"),
            Err(AttachmentParseError::MissingMessage)
        );
        assert_eq!(
            parse_attachment_offer(b"hello\x001:a:1:1:1:\x072:b:1:1:1:\x07"),
            Err(AttachmentParseError::MultipleAttachments)
        );
    }

    #[test]
    fn rejects_malformed_fields_and_unsupported_kind() {
        assert_eq!(
            parse_attachment_offer(b"hello\x00x:a:1:1:1:"),
            Err(AttachmentParseError::InvalidHex)
        );
        assert_eq!(
            parse_attachment_offer(b"hello\x001:a:1:1:2:"),
            Err(AttachmentParseError::UnsupportedFileKind)
        );
        assert_eq!(
            parse_attachment_offer(b"hello\x001:a:1:1:1:extra"),
            Err(AttachmentParseError::UnsupportedExtension)
        );
    }

    #[test]
    fn rejects_truncated_input_at_each_metadata_boundary() {
        let full = b"hello\x001:name:10:20:1:";
        for end in 0..full.len() {
            let result = parse_attachment_offer(&full[..end]);
            assert!(result.is_err(), "unexpected success at {end}");
        }
    }
}
