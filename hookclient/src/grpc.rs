//! Makes unary gRPC calls on one HTTP/2 connection to a Unix socket.
//!
//! The client sends one call at a time, and it does not compress. It accepts an
//! answer only when the complete message arrived. Any other event is a failure,
//! and the full program then handles the hook.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use crate::Failure;

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const HEADER_SIZE: usize = 9;
const MESSAGE_PREFIX: usize = 5;
/// The largest frame that a peer accepts without another setting.
const FRAME_LIMIT: usize = 16 * 1024;
/// The amount of data that a peer accepts before it sends an update.
const INITIAL_WINDOW: i64 = 65_535;
/// The amount of data that this client accepts, which is more than any answer.
const OWN_WINDOW: u32 = 16 * 1024 * 1024;
const MAXIMUM_ANSWER: usize = 4 * 1024 * 1024;

const DATA: u8 = 0;
const HEADERS: u8 = 1;
const RESET: u8 = 3;
const SETTINGS: u8 = 4;
const PING: u8 = 6;
const GO_AWAY: u8 = 7;
const WINDOW_UPDATE: u8 = 8;

const END_STREAM: u8 = 1;
const ACKNOWLEDGE: u8 = 1;
const END_HEADERS: u8 = 4;
const PADDED: u8 = 8;

const INITIAL_WINDOW_SETTING: u16 = 4;

pub struct Connection<'a> {
    stream: UnixStream,
    remaining: &'a dyn Fn() -> Option<Duration>,
    next_stream: u32,
    shared_window: i64,
    stream_window: i64,
    peer_window: i64,
    received: Vec<u8>,
    used: usize,
}

struct Frame {
    kind: u8,
    flags: u8,
    stream: u32,
    payload: Vec<u8>,
}

fn put_frame(output: &mut Vec<u8>, kind: u8, flags: u8, stream: u32, payload: &[u8]) {
    let size = u32::try_from(payload.len())
        .unwrap_or(u32::MAX)
        .to_be_bytes();
    output.extend_from_slice(&size[1..]);
    output.push(kind);
    output.push(flags);
    output.extend_from_slice(&stream.to_be_bytes());
    output.extend_from_slice(payload);
}

/// Adds a header without compression. Every text here is shorter than 127 bytes.
fn put_header(output: &mut Vec<u8>, name: &str, value: &str) {
    output.push(0);
    for text in [name, value] {
        debug_assert!(text.len() < 127);
        output.push(text.len().to_le_bytes()[0]);
        output.extend_from_slice(text.as_bytes());
    }
}

fn big_endian(bytes: &[u8]) -> u32 {
    bytes
        .iter()
        .fold(0, |value, byte| value << 8 | u32::from(*byte))
}

impl<'a> Connection<'a> {
    pub fn open(path: &Path, remaining: &'a dyn Fn() -> Option<Duration>) -> Result<Self, Failure> {
        Ok(Self {
            // A stopped daemon must select the failure policy, also when a full
            // connection queue would return the same error as a time limit.
            stream: UnixStream::connect(path).map_err(|_| Failure::Unusual)?,
            remaining,
            next_stream: 1,
            shared_window: INITIAL_WINDOW,
            stream_window: INITIAL_WINDOW,
            peer_window: INITIAL_WINDOW,
            received: Vec::with_capacity(FRAME_LIMIT),
            used: 0,
        })
    }

    pub fn call(&mut self, method: &str, message: &[u8]) -> Result<Vec<u8>, Failure> {
        let stream = self.next_stream;
        self.next_stream += 2;
        self.stream_window = self.peer_window;

        let mut output = Vec::with_capacity(message.len() + 512);
        if stream == 1 {
            output.extend_from_slice(PREFACE);
            let mut settings = INITIAL_WINDOW_SETTING.to_be_bytes().to_vec();
            settings.extend_from_slice(&OWN_WINDOW.to_be_bytes());
            put_frame(&mut output, SETTINGS, 0, 0, &settings);
            put_frame(&mut output, WINDOW_UPDATE, 0, 0, &OWN_WINDOW.to_be_bytes());
        }

        let mut headers = Vec::with_capacity(160);
        put_header(&mut headers, ":method", "POST");
        put_header(&mut headers, ":scheme", "http");
        put_header(
            &mut headers,
            ":path",
            &format!("/agentgate.AgentGateD/{method}"),
        );
        put_header(&mut headers, ":authority", "localhost");
        put_header(&mut headers, "content-type", "application/grpc");
        put_header(&mut headers, "te", "trailers");
        put_frame(&mut output, HEADERS, END_HEADERS, stream, &headers);

        let size = u32::try_from(message.len()).map_err(|_| Failure::Unusual)?;
        let mut body = Vec::with_capacity(message.len() + MESSAGE_PREFIX);
        body.push(0);
        body.extend_from_slice(&size.to_be_bytes());
        body.extend_from_slice(message);

        let mut answer = Vec::new();
        self.send_body(&mut output, stream, &body, &mut answer)?;

        loop {
            if let Some(message) = complete_message(&answer)? {
                return Ok(message);
            }
            self.receive(stream, &mut answer)?;
        }
    }

    /// Sends the body in frames, and waits when the peer cannot accept more data.
    fn send_body(
        &mut self,
        output: &mut Vec<u8>,
        stream: u32,
        body: &[u8],
        answer: &mut Vec<u8>,
    ) -> Result<(), Failure> {
        let mut rest = body;
        while !rest.is_empty() {
            let window = self.shared_window.min(self.stream_window);
            let size = usize::try_from(window)
                .unwrap_or(0)
                .min(FRAME_LIMIT)
                .min(rest.len());
            if size == 0 {
                self.write(output)?;
                self.receive(stream, answer)?;
                continue;
            }

            let (part, next) = rest.split_at(size);
            rest = next;
            let flags = if rest.is_empty() { END_STREAM } else { 0 };
            put_frame(output, DATA, flags, stream, part);
            let sent = i64::try_from(size).unwrap_or(i64::MAX);
            self.shared_window -= sent;
            self.stream_window -= sent;
        }

        self.write(output)
    }

    fn write(&mut self, output: &mut Vec<u8>) -> Result<(), Failure> {
        let limit = (self.remaining)().ok_or(Failure::Expired)?;
        self.stream.set_write_timeout(Some(limit))?;
        self.stream.write_all(output)?;
        output.clear();

        Ok(())
    }

    /// Reads one frame and applies it.
    fn receive(&mut self, stream: u32, answer: &mut Vec<u8>) -> Result<(), Failure> {
        let frame = self.next_frame()?;
        match frame.kind {
            DATA if frame.stream == stream => {
                answer.extend_from_slice(data_of(&frame)?);
                let complete = complete_message(answer)?.is_some();
                if frame.flags & END_STREAM != 0 && !complete {
                    return Err(Failure::Unusual);
                }
            }
            // The last headers of a call have its status. They arrive before a
            // complete message only when the call failed.
            HEADERS if frame.stream == stream && frame.flags & END_STREAM != 0 => {
                return Err(Failure::Unusual);
            }
            RESET if frame.stream == stream => return Err(Failure::Unusual),
            GO_AWAY => return Err(Failure::Unusual),
            SETTINGS if frame.flags & ACKNOWLEDGE == 0 => {
                for setting in frame.payload.chunks_exact(6) {
                    if big_endian(&setting[..2]) == u32::from(INITIAL_WINDOW_SETTING) {
                        let window = i64::from(big_endian(&setting[2..]));
                        self.stream_window += window - self.peer_window;
                        self.peer_window = window;
                    }
                }
                self.reply(SETTINGS, &[])?;
            }
            PING if frame.flags & ACKNOWLEDGE == 0 => self.reply(PING, &frame.payload)?,
            WINDOW_UPDATE if frame.payload.len() == 4 => {
                let added = i64::from(big_endian(&frame.payload) & 0x7fff_ffff);
                if frame.stream == 0 {
                    self.shared_window += added;
                } else if frame.stream == stream {
                    self.stream_window += added;
                }
            }
            _ => {}
        }

        Ok(())
    }

    fn reply(&mut self, kind: u8, payload: &[u8]) -> Result<(), Failure> {
        let mut output = Vec::with_capacity(HEADER_SIZE + payload.len());
        put_frame(&mut output, kind, ACKNOWLEDGE, 0, payload);

        self.write(&mut output)
    }

    fn next_frame(&mut self) -> Result<Frame, Failure> {
        self.fill(HEADER_SIZE)?;
        let header = &self.received[self.used..self.used + HEADER_SIZE];
        let size = big_endian(&header[..3]) as usize;
        let (kind, flags) = (header[3], header[4]);
        let stream = big_endian(&header[5..9]) & 0x7fff_ffff;
        if size > FRAME_LIMIT {
            return Err(Failure::Unusual);
        }

        self.fill(HEADER_SIZE + size)?;
        let start = self.used + HEADER_SIZE;
        let payload = self.received[start..start + size].to_vec();
        self.used = start + size;
        if self.used == self.received.len() {
            self.received.clear();
            self.used = 0;
        }

        Ok(Frame {
            kind,
            flags,
            stream,
            payload,
        })
    }

    /// Reads until the buffer has this number of unused bytes.
    fn fill(&mut self, size: usize) -> Result<(), Failure> {
        let mut part = [0; FRAME_LIMIT];
        while self.received.len() - self.used < size {
            let limit = (self.remaining)().ok_or(Failure::Expired)?;
            self.stream.set_read_timeout(Some(limit))?;
            match self.stream.read(&mut part) {
                Ok(0) => return Err(Failure::Unusual),
                Ok(count) => self.received.extend_from_slice(&part[..count]),
                Err(error) => match Failure::from(error) {
                    // The next pass uses the configured limit.
                    Failure::Expired => {}
                    unusual @ Failure::Unusual => return Err(unusual),
                },
            }
        }

        Ok(())
    }
}

fn data_of(frame: &Frame) -> Result<&[u8], Failure> {
    if frame.flags & PADDED == 0 {
        return Ok(&frame.payload);
    }

    let (padding, rest) = frame.payload.split_first().ok_or(Failure::Unusual)?;
    let size = rest
        .len()
        .checked_sub(usize::from(*padding))
        .ok_or(Failure::Unusual)?;

    Ok(&rest[..size])
}

/// Returns the message when all of its bytes arrived.
fn complete_message(answer: &[u8]) -> Result<Option<Vec<u8>>, Failure> {
    if answer.len() < MESSAGE_PREFIX {
        return Ok(None);
    }

    let (prefix, message) = answer.split_at(MESSAGE_PREFIX);
    let size = big_endian(&prefix[1..]) as usize;
    if prefix[0] != 0 || size > MAXIMUM_ANSWER || message.len() > size {
        return Err(Failure::Unusual);
    }

    Ok((message.len() == size).then(|| message.to_vec()))
}
