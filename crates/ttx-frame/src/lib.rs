//! Wire encoding of ttx evidence frames: the protobuf messages in
//! `proto/frames.proto`, generated with prost, plus encode and decode
//! helpers. A ttx-log segment frame's payload is one encoded [`v1::Frame`].

use thiserror::Error;

pub use prost::Message;

/// Count of terminal output discarded because tty identity became uncertain.
pub const OUTPUT_DISCARD_REASON: &str = "output discarded after process events were lost";

// Generated: a frame is decoded and handed on once, so the size of its largest body is not
// worth a box on every other.
#[allow(clippy::large_enum_variant)]
pub mod v1 {
    include!(concat!(env!("OUT_DIR"), "/ttx.frame.v1.rs"));
}

/// The owned terminal's submission queue messages (`proto/queue.proto`).
pub mod queue {
    include!(concat!(env!("OUT_DIR"), "/ttx.queue.v1.rs"));
}

#[derive(Debug, Error)]
pub enum FrameError {
    #[error("frame does not decode: {0}")]
    Decode(#[from] prost::DecodeError),
}

pub fn encode(frame: &v1::Frame) -> Vec<u8> {
    frame.encode_to_vec()
}

/// [`encode`] into `buf`, replacing what it held: a buffer kept across frames is not allocated
/// again for each.
pub fn encode_into(frame: &v1::Frame, buf: &mut Vec<u8>) {
    buf.clear();
    frame
        .encode(buf)
        .expect("invariant: a Vec grows to hold any frame");
}

pub fn decode(payload: &[u8]) -> Result<v1::Frame, FrameError> {
    Ok(v1::Frame::decode(payload)?)
}

/// The frame's body kind as a short name, for listings.
pub fn kind(frame: &v1::Frame) -> &'static str {
    use v1::frame::Body;
    match frame.body {
        Some(Body::Output(_)) => "output",
        Some(Body::Input(_)) => "input",
        Some(Body::Gap(_)) => "gap",
        Some(Body::Exec(_)) => "exec",
        Some(Body::Exit(_)) => "exit",
        Some(Body::Handoff(_)) => "handoff",
        Some(Body::Terminal(_)) => "terminal",
        Some(Body::Release(_)) => "release",
        Some(Body::State(_)) => "state",
        Some(Body::Held(_)) => "held",
        Some(Body::Ctty(_)) => "ctty",
        Some(Body::Assertion(_)) => "assertion",
        Some(Body::Marker(_)) => "marker",
        Some(Body::Chunk(_)) => "chunk",
        Some(Body::Submission(_)) => "submission",
        Some(Body::Command(_)) => "command",
        Some(Body::Owner(_)) => "owner",
        Some(Body::Args(_)) => "args",
        Some(Body::Run(_)) => "run",
        None => "empty",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use v1::frame::Body;

    #[test]
    fn output_frame_round_trips() {
        let frame = v1::Frame {
            time: Some(v1::Time {
                mono_ns: 7,
                unix_ns: 1_700_000_000_000_000_007,
            }),
            body: Some(Body::Output(v1::Output {
                writer: Some(v1::Writer {
                    pid: 1,
                    tgid: 1,
                    fd: 2,
                    comm: "cat".into(),
                }),
                data: b"hello\r\n".to_vec(),
                seq: 0,
                total: 7,
            })),
        };
        let back = decode(&encode(&frame)).expect("decode");
        assert_eq!(back, frame);
        assert_eq!(kind(&back), "output");
    }

    #[test]
    fn garbage_is_a_decode_error() {
        assert!(matches!(
            decode(&[0xff, 0xff, 0xff]),
            Err(FrameError::Decode(_))
        ));
    }

    #[test]
    fn an_empty_payload_is_an_empty_frame() {
        let frame = decode(&[]).expect("empty message is valid protobuf");
        assert_eq!(kind(&frame), "empty");
    }
}
