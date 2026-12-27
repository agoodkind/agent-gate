//! Writes and reads the parts of the Protocol Buffers format that the client uses.

use crate::Failure;

const VARINT: u64 = 0;
const FIXED64: u64 = 1;
const BYTES: u64 = 2;
const FIXED32: u64 = 5;

fn put_varint(output: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        output.push(value.to_le_bytes()[0] | 0x80);
        value >>= 7;
    }
    output.push(value.to_le_bytes()[0]);
}

/// Adds a string, bytes, or message field. The format omits an empty string.
pub fn put_text(output: &mut Vec<u8>, field: u64, value: &[u8]) {
    if !value.is_empty() {
        put_message(output, field, value);
    }
}

/// Adds a message field, also when the message is empty.
pub fn put_message(output: &mut Vec<u8>, field: u64, value: &[u8]) {
    put_varint(output, field << 3 | BYTES);
    put_varint(output, value.len() as u64);
    output.extend_from_slice(value);
}

pub enum Value<'a> {
    Number(u64),
    Bytes(&'a [u8]),
}

fn take_varint(input: &mut &[u8]) -> Result<u64, Failure> {
    let mut value = 0;
    for shift in (0..64).step_by(7) {
        let (first, rest) = input.split_first().ok_or(Failure::Unusual)?;
        *input = rest;
        value |= u64::from(first & 0x7f) << shift;
        if first & 0x80 == 0 {
            return Ok(value);
        }
    }

    Err(Failure::Unusual)
}

fn take_bytes<'a>(input: &mut &'a [u8], size: u64) -> Result<&'a [u8], Failure> {
    let size = usize::try_from(size).map_err(|_| Failure::Unusual)?;
    let (taken, rest) = input.split_at_checked(size).ok_or(Failure::Unusual)?;
    *input = rest;

    Ok(taken)
}

/// Returns the next field. The caller ignores a field that it does not know, which
/// lets a newer daemon add one.
pub fn next_field<'a>(input: &mut &'a [u8]) -> Result<Option<(u64, Value<'a>)>, Failure> {
    if input.is_empty() {
        return Ok(None);
    }

    let key = take_varint(input)?;
    let value = match key & 7 {
        VARINT => Value::Number(take_varint(input)?),
        FIXED64 => Value::Bytes(take_bytes(input, 8)?),
        BYTES => {
            let size = take_varint(input)?;
            Value::Bytes(take_bytes(input, size)?)
        }
        FIXED32 => Value::Bytes(take_bytes(input, 4)?),
        _ => return Err(Failure::Unusual),
    };

    Ok(Some((key >> 3, value)))
}
