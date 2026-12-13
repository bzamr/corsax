//! Length-prefixed JSON framing and `SCM_RIGHTS` descriptor passing.

use std::io;

#[cfg(unix)]
use std::mem::MaybeUninit;
#[cfg(unix)]
use std::os::fd::{BorrowedFd, OwnedFd};
#[cfg(unix)]
use std::os::unix::net::UnixStream;

use serde::{Serialize, de::DeserializeOwned};

use super::{MAX_IPC_MESSAGE_BYTES, NetdError};

/// Receive buffer headroom past [`MAX_IPC_MESSAGE_BYTES`] plus the
/// 4-byte length prefix, so an oversized single message fills the
/// buffer instead of looking complete.
#[cfg(unix)]
const RECV_BUFFER_BYTES: usize = MAX_IPC_MESSAGE_BYTES + 5;

/// Encodes one protocol message as a length-prefixed frame: a
/// 4-byte big-endian payload length followed by the JSON payload.
///
/// # Errors
///
/// Returns [`NetdError::Protocol`] when serialization fails or the
/// JSON payload exceeds [`MAX_IPC_MESSAGE_BYTES`].
pub fn encode_frame<T: Serialize>(value: &T) -> Result<Vec<u8>, NetdError> {
    let payload = serde_json::to_vec(value)
        .map_err(|error| NetdError::protocol(format!("failed to serialize message: {error}")))?;
    if payload.len() > MAX_IPC_MESSAGE_BYTES {
        return Err(NetdError::protocol(format!(
            "serialized message is {} bytes, exceeding the {MAX_IPC_MESSAGE_BYTES}-byte limit",
            payload.len()
        )));
    }
    let len = u32::try_from(payload.len()).map_err(|_| {
        NetdError::protocol("serialized message length does not fit in a u32".to_owned())
    })?;
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

/// Decodes one length-prefixed frame produced by [`encode_frame`].
///
/// # Errors
///
/// Returns [`NetdError::Protocol`] when the frame is shorter than
/// its length prefix, the declared length does not match the bytes
/// present, the payload exceeds [`MAX_IPC_MESSAGE_BYTES`], or the
/// JSON does not deserialize as `T`.
pub fn decode_frame<T: DeserializeOwned>(frame: &[u8]) -> Result<T, NetdError> {
    let Some((len_bytes, payload)) = frame.split_at_checked(4) else {
        return Err(NetdError::protocol(format!(
            "frame of {} bytes is shorter than its 4-byte length prefix",
            frame.len()
        )));
    };
    let len_array: [u8; 4] = len_bytes
        .try_into()
        .map_err(|_| NetdError::protocol("frame length prefix is not four bytes".to_owned()))?;
    let declared = usize::try_from(u32::from_be_bytes(len_array))
        .map_err(|_| NetdError::protocol("frame length does not fit in usize".to_owned()))?;
    if declared > MAX_IPC_MESSAGE_BYTES {
        return Err(NetdError::protocol(format!(
            "frame declares {declared} payload bytes, exceeding the {MAX_IPC_MESSAGE_BYTES}-byte limit"
        )));
    }
    if declared != payload.len() {
        return Err(NetdError::protocol(format!(
            "frame declares {declared} payload bytes but carries {}",
            payload.len()
        )));
    }
    serde_json::from_slice(payload)
        .map_err(|error| NetdError::protocol(format!("failed to parse message: {error}")))
}

/// Sends one whole frame (produced by [`encode_frame`]) in a single
/// `sendmsg`, optionally attaching one descriptor as `SCM_RIGHTS`.
///
/// The single-send shape is load-bearing: ancillary data attaches
/// to the first byte of the `sendmsg`, and the protocol is
/// synchronous (one outstanding request), so the peer's single
/// `recvmsg` recovers exactly this frame with its descriptor.
///
/// # Errors
///
/// Returns [`NetdError::Protocol`] for an oversized frame or a
/// partial send, and [`NetdError::Io`] when the socket fails.
#[cfg(unix)]
pub fn send_message(
    stream: &UnixStream,
    frame: &[u8],
    fd: Option<BorrowedFd<'_>>,
) -> Result<(), NetdError> {
    if frame.is_empty() {
        // A zero-length `sendmsg` on a stream socket queues no
        // data, and the kernel silently drops any ancillary
        // descriptor attached to it — refuse instead of losing it.
        return Err(NetdError::protocol(
            "cannot send an empty frame (it would silently drop any passed descriptor)".to_owned(),
        ));
    }
    if frame.len() > MAX_IPC_MESSAGE_BYTES + 4 {
        return Err(NetdError::protocol(format!(
            "frame is {} bytes, exceeding the {}-byte limit",
            frame.len(),
            MAX_IPC_MESSAGE_BYTES + 4
        )));
    }
    let mut control_space = vec![MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = rustix::net::SendAncillaryBuffer::new(&mut control_space);
    // Kept in a `Vec` so the borrowed slice staged in the ancillary
    // buffer outlives the `sendmsg` below.
    let passed_fds: Vec<BorrowedFd<'_>> = fd.into_iter().collect();
    if !passed_fds.is_empty() {
        let pushed = control.push(rustix::net::SendAncillaryMessage::ScmRights(&passed_fds));
        if !pushed {
            return Err(NetdError::protocol(
                "failed to stage descriptor for SCM_RIGHTS".to_owned(),
            ));
        }
    }
    let iov = [rustix::io::IoSlice::new(frame)];
    let sent = rustix::net::sendmsg(stream, &iov, &mut control, rustix::net::SendFlags::empty())
        .map_err(|error| NetdError::io(io::Error::from(error)))?;
    if sent != frame.len() {
        return Err(NetdError::protocol(format!(
            "partial send: {sent} of {} frame bytes sent",
            frame.len()
        )));
    }
    Ok(())
}

/// Receives one whole frame with a single `recvmsg`, collecting any
/// `SCM_RIGHTS` descriptors it carried.
///
/// Returns an empty payload (and no descriptors) when the peer
/// closed the connection cleanly; callers distinguish EOF from a
/// malformed frame that way. A frame larger than
/// [`MAX_IPC_MESSAGE_BYTES`] (plus prefix) is rejected, as is
/// truncated ancillary data; descriptors received alongside a
/// rejected frame are closed, never leaked.
///
/// # Errors
///
/// Returns [`NetdError::Protocol`] for a truncated or oversized
/// message or descriptors attached to an empty message, and
/// [`NetdError::Io`] when the socket fails. Received descriptors
/// are requested with `MSG_CMSG_CLOEXEC`.
#[cfg(unix)]
pub fn recv_message(stream: &UnixStream) -> Result<(Vec<u8>, Vec<OwnedFd>), NetdError> {
    let mut buffer = vec![0_u8; RECV_BUFFER_BYTES];
    let mut iov = [rustix::io::IoSliceMut::new(&mut buffer)];
    let mut control_space = vec![MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = rustix::net::RecvAncillaryBuffer::new(&mut control_space);
    // `CMSG_CLOEXEC` is requested explicitly so passed descriptors
    // never leak into child processes the caller may spawn.
    let received = rustix::net::recvmsg(
        stream,
        &mut iov,
        &mut control,
        rustix::net::RecvFlags::CMSG_CLOEXEC,
    )
    .map_err(|error| NetdError::io(io::Error::from(error)))?;
    // Drain before any early return: descriptors the kernel
    // installed must be collected (and dropped on the error paths
    // below), never leaked as bare raw fds.
    let mut fds = Vec::new();
    for message in control.drain() {
        if let rustix::net::RecvAncillaryMessage::ScmRights(mut iter) = message {
            fds.extend(iter.by_ref());
        }
    }
    if received.bytes == 0 {
        if fds.is_empty() {
            return Ok((Vec::new(), Vec::new()));
        }
        return Err(NetdError::protocol(format!(
            "peer sent {} descriptor(s) with an empty message",
            fds.len()
        )));
    }
    if received.flags.contains(rustix::net::ReturnFlags::CTRUNC) {
        return Err(NetdError::protocol(
            "ancillary data was truncated (more than one descriptor passed)".to_owned(),
        ));
    }
    if received.flags.contains(rustix::net::ReturnFlags::TRUNC) || received.bytes >= buffer.len() {
        return Err(NetdError::protocol(format!(
            "message exceeds the {MAX_IPC_MESSAGE_BYTES}-byte limit"
        )));
    }
    buffer.truncate(received.bytes);
    Ok((buffer, fds))
}
