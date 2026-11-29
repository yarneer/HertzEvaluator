use std::{error::Error, fmt, time::Duration};

pub(crate) fn put_u64(encoded: &mut Vec<u8>, value: u64) {
    encoded.extend_from_slice(&value.to_be_bytes());
}

pub(crate) fn put_string(encoded: &mut Vec<u8>, value: &str) {
    put_u64(encoded, value.len() as u64);
    encoded.extend_from_slice(value.as_bytes());
}

/// Writes a count and then each string, the shape `case-v1` already uses for
/// required facts.
pub(crate) fn put_strings(encoded: &mut Vec<u8>, values: &[String]) {
    put_u64(encoded, values.len() as u64);
    for value in values {
        put_string(encoded, value);
    }
}

pub(crate) fn put_duration(encoded: &mut Vec<u8>, value: Option<Duration>) {
    match value {
        None => encoded.push(0),
        Some(duration) => {
            encoded.push(1);
            put_u64(encoded, duration.as_secs());
            encoded.extend_from_slice(&duration.subsec_nanos().to_be_bytes());
        }
    }
}

const NANOS_PER_SECOND: u32 = 1_000_000_000;

/// No `Duration` has a nanosecond field of [`NANOS_PER_SECOND`] or more, so
/// bytes that hold one did not come from [`put_duration`]. `Duration::new`
/// would carry the field into the seconds and return a duration that differs
/// from the stored bytes.
pub(crate) fn parse_duration(seconds: u64, nanoseconds: u32) -> Option<Duration> {
    if nanoseconds >= NANOS_PER_SECOND {
        return None;
    }
    Some(Duration::new(seconds, nanoseconds))
}

pub(crate) fn write_digest(
    formatter: &mut fmt::Formatter<'_>,
    prefix: &str,
    digest: &[u8; 32],
) -> fmt::Result {
    formatter.write_str(prefix)?;
    for byte in digest {
        write!(formatter, "{byte:02x}")?;
    }
    Ok(())
}

pub(crate) fn parse_digest(prefix: &'static str, text: &str) -> Result<[u8; 32], ParseIdError> {
    let hexadecimal = text
        .strip_prefix(prefix)
        .ok_or(ParseIdError::WrongPrefix { expected: prefix })?;
    if hexadecimal.len() != 64 {
        return Err(ParseIdError::BadDigest);
    }
    let mut digest = [0; 32];
    let (pairs, _) = hexadecimal.as_bytes().as_chunks::<2>();
    for (byte, [high, low]) in digest.iter_mut().zip(pairs) {
        let high = nibble(*high).ok_or(ParseIdError::BadDigest)?;
        let low = nibble(*low).ok_or(ParseIdError::BadDigest)?;
        *byte = (high << 4) | low;
    }
    Ok(digest)
}

const fn nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

/// Text that is not a well-formed id of the expected kind.
///
/// A `case-v1-sha256:` string parsed as a [`crate::PinId`] is
/// [`ParseIdError::WrongPrefix`], so a caller that confuses the two kinds of id
/// fails where the text is parsed rather than at a store lookup that reports a
/// missing pin.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParseIdError {
    /// The text does not start with the expected id prefix.
    WrongPrefix { expected: &'static str },
    /// The text is not exactly 64 lowercase hexadecimal digits after the prefix.
    BadDigest,
}

impl fmt::Display for ParseIdError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongPrefix { expected } => write!(formatter, "id must start with {expected}"),
            Self::BadDigest => formatter.write_str("id digest must be 64 lowercase hex digits"),
        }
    }
}

impl Error for ParseIdError {}
