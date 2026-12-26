//! Strict `SCM_RIGHTS` passing of exactly one raw fd over a Unix stream socket.
//!
//! Send and receive use a one-byte marker payload (required to carry ancillary
//! data on `AF_UNIX` stream sockets) and reject any deviation from a single
//! `SOL_SOCKET`/`SCM_RIGHTS` control message holding exactly one descriptor.
//! Every received descriptor is owned by a drop guard so stray fds are always
//! closed, including on rejection paths.

use std::io;
use std::mem;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::ptr;

/// Payload byte accompanying the ancillary descriptor.
const FD_MARKER: u8 = 0xA5;
/// Number of control-message slots available on receive so extra descriptors
/// are detected and closed rather than left queued in the kernel.
const RECV_CMSG_SLOTS: u32 = 4;

/// Failure while sending or receiving a single fd via `SCM_RIGHTS`.
#[derive(Debug, thiserror::Error)]
pub enum FdPassError {
    /// Socket I/O failed.
    #[error("fd passing i/o failed: {0}")]
    Io(#[from] io::Error),
    /// The peer closed the stream without sending the marker byte.
    #[error("unexpected end of stream while passing fd")]
    Eof,
    /// The marker byte did not match the expected value.
    #[error("unexpected fd marker byte {0:#04x}")]
    UnexpectedMarker(u8),
    /// Kernel truncated the ancillary data (`MSG_CTRUNC`).
    #[error("ancillary data truncated (msg_flags={0:#x})")]
    ControlTruncated(i32),
    /// Kernel truncated the payload (`MSG_TRUNC`).
    #[error("message payload truncated (msg_flags={0:#x})")]
    DataTruncated(i32),
    /// An unexpected control message level/type was received.
    #[error("unexpected cmsg level={0}, type={1}")]
    UnexpectedCmsg(i32, i32),
    /// `msg_controllen` did not equal `CMSG_SPACE(sizeof(RawFd))`.
    #[error("invalid msg_controllen {actual}, expected {expected}")]
    InvalidControlLength {
        /// Expected control buffer length for exactly one fd.
        expected: usize,
        /// Observed `msg_controllen`.
        actual: usize,
    },
    /// `cmsg_len` did not equal `CMSG_LEN(sizeof(RawFd))`.
    #[error("invalid cmsg_len {actual}, expected {expected}")]
    InvalidCmsgLen {
        /// Expected `cmsg_len` for exactly one fd.
        expected: usize,
        /// Observed `cmsg_len`.
        actual: usize,
    },
    /// Zero or more than one control message was received.
    #[error("expected exactly one cmsg, got {0}")]
    UnexpectedCmsgCount(usize),
    /// Zero or more than one descriptor was received.
    #[error("expected exactly one fd, got {0}")]
    UnexpectedFdCount(usize),
    /// The descriptor value was negative.
    #[error("received invalid fd {0}")]
    InvalidFd(RawFd),
    /// Internal buffer construction failed.
    #[error("failed to construct control message")]
    ControlBuffer,
}

/// Owns descriptors installed by the kernel and closes all of them on drop.
#[derive(Default)]
struct ReceivedFds(Vec<RawFd>);

impl ReceivedFds {
    /// Removes and returns the sole descriptor without closing it.
    fn take_one(&mut self) -> Result<RawFd, FdPassError> {
        if self.0.len() != 1 {
            return Err(FdPassError::UnexpectedFdCount(self.0.len()));
        }
        Ok(self.0.remove(0))
    }
}

impl Drop for ReceivedFds {
    fn drop(&mut self) {
        for fd in self.0.drain(..) {
            if fd >= 0 {
                // SAFETY: `fd` was installed into this process by the kernel via
                // SCM_RIGHTS and has not been closed or transferred elsewhere.
                unsafe {
                    libc::close(fd);
                }
            }
        }
    }
}

/// Sends exactly one raw fd over `stream` via `SCM_RIGHTS`.
///
/// The descriptor remains owned by the caller; the kernel duplicates it into
/// the receiving process.
///
/// # Errors
/// Returns [`FdPassError`] on I/O failure or an invalid descriptor.
#[cfg(target_os = "linux")]
pub fn send_fd(stream: &UnixStream, fd: RawFd) -> Result<(), FdPassError> {
    if fd < 0 {
        return Err(FdPassError::InvalidFd(fd));
    }
    let mut payload = [FD_MARKER];
    let mut iov = libc::iovec {
        iov_base: payload.as_mut_ptr().cast::<libc::c_void>(),
        iov_len: 1,
    };
    let fd_size = u32::try_from(mem::size_of::<RawFd>()).expect("RawFd size fits u32");
    // SAFETY: CMSG_SPACE is a pure layout calculation on the fd size.
    let control_len = unsafe { libc::CMSG_SPACE(fd_size) } as usize;
    // `u64` allocation guarantees at least 8-byte alignment for `cmsghdr`.
    let mut control = vec![0u64; control_len.div_ceil(mem::size_of::<u64>())];
    // SAFETY: `libc::msghdr` is a plain C struct; zeroing is a valid initial
    // state and all used fields are assigned below.
    let mut msg: libc::msghdr = unsafe { mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast::<libc::c_void>();
    msg.msg_controllen = control_len as _;

    // SAFETY: msg_controllen is CMSG_SPACE(sizeof(RawFd)) and the control buffer
    // is suitably aligned and zero-initialized, so CMSG_FIRSTHDR returns a valid
    // cmsghdr with room for exactly one RawFd at CMSG_DATA.
    let cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
    if cmsg.is_null() {
        return Err(FdPassError::ControlBuffer);
    }
    // SAFETY: `cmsg` points into the aligned control allocation with capacity
    // for one descriptor.
    unsafe {
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(fd_size) as _;
        ptr::copy_nonoverlapping(&fd, libc::CMSG_DATA(cmsg).cast::<RawFd>(), 1);
        msg.msg_controllen = libc::CMSG_SPACE(fd_size) as _;
    }

    loop {
        // SAFETY: `msg` describes one valid readable payload byte and one valid
        // aligned cmsg buffer holding exactly one SCM_RIGHTS descriptor.
        let n = unsafe { libc::sendmsg(stream.as_raw_fd(), &msg, 0) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(FdPassError::Io(err));
        }
        return if n == 1 {
            Ok(())
        } else {
            Err(FdPassError::Eof)
        };
    }
}

/// Receives exactly one raw fd via `SCM_RIGHTS`, strictly validating the cmsg.
///
/// Rejects `MSG_CTRUNC`/`MSG_TRUNC`, unexpected cmsg level/type, any `cmsg_len`
/// mismatch, extra cmsgs, or extra fds. All received fds are closed on rejection.
/// The returned [`RawFd`] is owned by the caller and must be closed (e.g. via
/// [`std::os::fd::OwnedFd`]).
///
/// # Errors
/// Returns [`FdPassError`] on I/O failure, missing marker, truncation, or any
/// ancillary-data violation.
#[cfg(target_os = "linux")]
pub fn recv_fd(stream: &UnixStream) -> Result<RawFd, FdPassError> {
    let fd_size = u32::try_from(mem::size_of::<RawFd>()).expect("RawFd size fits u32");
    // SAFETY: CMSG_SPACE is a pure layout calculation.
    let control_len = unsafe { libc::CMSG_SPACE(RECV_CMSG_SLOTS * fd_size) } as usize;
    let mut control = vec![0u64; control_len.div_ceil(mem::size_of::<u64>())];
    let mut payload = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: payload.as_mut_ptr().cast::<libc::c_void>(),
        iov_len: 1,
    };
    // SAFETY: `libc::msghdr` is a plain C struct; zeroing is a valid initial
    // state and all used fields are assigned below.
    let mut msg: libc::msghdr = unsafe { mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast::<libc::c_void>();
    msg.msg_controllen = control_len as _;

    let n = loop {
        // SAFETY: `msg` describes a valid 1-byte payload buffer and an aligned
        // control buffer of `control_len` bytes; recvmsg writes within them.
        let n = unsafe { libc::recvmsg(stream.as_raw_fd(), &mut msg, 0) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(FdPassError::Io(err));
        }
        break n;
    };

    // Collect every descriptor first so the guard closes all of them on any error.
    let mut received = ReceivedFds::default();
    let mut cmsgs = Vec::new();
    // SAFETY: msg_controllen from recvmsg bounds the control buffer returned by
    // the kernel; CMSG_FIRSTHDR/CMSG_NXTHDR only interpolate within that range.
    let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
    while !cmsg.is_null() {
        // SAFETY: `cmsg` is a valid header inside the received control buffer.
        let header = unsafe {
            (
                (*cmsg).cmsg_level,
                (*cmsg).cmsg_type,
                (*cmsg).cmsg_len as usize,
            )
        };
        cmsgs.push(header);
        if header.0 == libc::SOL_SOCKET && header.1 == libc::SCM_RIGHTS {
            let fd_count = fd_count_in_cmsg(header.2);
            // SAFETY: fd_count is derived from cmsg_len, which the kernel set to
            // the number of installed descriptors; CMSG_DATA points to them.
            let data = unsafe { libc::CMSG_DATA(cmsg).cast::<RawFd>() };
            for i in 0..fd_count {
                // SAFETY: index i < fd_count is within the installed descriptors.
                let fd = unsafe { ptr::read_unaligned(data.add(i)) };
                received.0.push(fd);
            }
        }
        // SAFETY: `msg` and `cmsg` are valid headers from the received control data.
        cmsg = unsafe { libc::CMSG_NXTHDR(&msg, cmsg) };
    }

    let flags = msg.msg_flags;
    if flags & libc::MSG_CTRUNC != 0 {
        return Err(FdPassError::ControlTruncated(flags));
    }
    if flags & libc::MSG_TRUNC != 0 {
        return Err(FdPassError::DataTruncated(flags));
    }
    if n != 1 {
        return Err(FdPassError::Eof);
    }
    if payload[0] != FD_MARKER {
        return Err(FdPassError::UnexpectedMarker(payload[0]));
    }
    if cmsgs.len() != 1 {
        return Err(FdPassError::UnexpectedCmsgCount(cmsgs.len()));
    }
    let (level, ty, actual_len) = cmsgs[0];
    if level != libc::SOL_SOCKET || ty != libc::SCM_RIGHTS {
        return Err(FdPassError::UnexpectedCmsg(level, ty));
    }
    // SAFETY: CMSG_LEN is a pure layout calculation.
    let expected_len = unsafe { libc::CMSG_LEN(fd_size) } as usize;
    if actual_len != expected_len {
        return Err(FdPassError::InvalidCmsgLen {
            expected: expected_len,
            actual: actual_len,
        });
    }
    // SAFETY: CMSG_SPACE is a pure layout calculation.
    let expected_control_len = unsafe { libc::CMSG_SPACE(fd_size) } as usize;
    if msg.msg_controllen as usize != expected_control_len {
        return Err(FdPassError::InvalidControlLength {
            expected: expected_control_len,
            actual: msg.msg_controllen as usize,
        });
    }
    if received.0.iter().any(|&fd| fd < 0) {
        return Err(FdPassError::InvalidFd(-1));
    }
    received.take_one()
}

/// Number of descriptors carried by an `SCM_RIGHTS` control message.
fn fd_count_in_cmsg(cmsg_len: usize) -> usize {
    // SAFETY: CMSG_LEN(0) is a pure layout calculation returning the header size.
    let header_len = unsafe { libc::CMSG_LEN(0) } as usize;
    cmsg_len.saturating_sub(header_len) / mem::size_of::<RawFd>()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::io::{Read, Write};
    use std::os::fd::{FromRawFd, OwnedFd};

    fn enable_passcred(stream: &UnixStream) {
        let enable = 1i32;
        // SAFETY: `stream` is a valid UDS fd and `enable` is a valid int option value.
        let rc = unsafe {
            libc::setsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PASSCRED,
                (&enable as *const i32).cast::<libc::c_void>(),
                mem::size_of_val(&enable) as libc::socklen_t,
            )
        };
        assert_eq!(rc, 0, "enable SO_PASSCRED");
    }

    fn raw_sendmsg(
        stream: &UnixStream,
        payload: &[u8],
        cmsg_data: &[u8],
        cmsg_type: i32,
    ) -> io::Result<usize> {
        let mut iov = libc::iovec {
            iov_base: payload.as_ptr().cast_mut().cast::<libc::c_void>(),
            iov_len: payload.len(),
        };
        // SAFETY: CMSG_SPACE is a pure layout calculation on the cmsg data length.
        let slot_len = unsafe { libc::CMSG_SPACE(cmsg_data.len() as u32) } as usize;
        let mut control = vec![0u64; slot_len.div_ceil(mem::size_of::<u64>())];
        // SAFETY: `libc::msghdr` is a plain C struct; zeroing is a valid initial
        // state and all used fields are assigned below.
        let mut msg: libc::msghdr = unsafe { mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast::<libc::c_void>();
        msg.msg_controllen = slot_len as _;
        // SAFETY: msg_controllen is CMSG_SPACE(...) and `control` is aligned, so
        // CMSG_FIRSTHDR returns a valid cmsghdr with room for `cmsg_data`.
        let cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
        assert!(!cmsg.is_null());
        // SAFETY: `cmsg` points into the aligned control allocation with capacity
        // for `cmsg_data`; CMSG_DATA has room for that many bytes.
        unsafe {
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = cmsg_type;
            (*cmsg).cmsg_len = libc::CMSG_LEN(cmsg_data.len() as u32) as _;
            ptr::copy_nonoverlapping(cmsg_data.as_ptr(), libc::CMSG_DATA(cmsg), cmsg_data.len());
        }
        loop {
            // SAFETY: test constructs a valid iovec and cmsg buffer with real fds.
            let n = unsafe { libc::sendmsg(stream.as_raw_fd(), &msg, 0) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            return Ok(n as usize);
        }
    }

    #[test]
    fn sends_and_receives_exactly_one_fd() {
        let (client, server) = UnixStream::pair().expect("uds pair");
        let file = File::open("Cargo.toml").expect("open Cargo.toml");
        send_fd(&client, file.as_raw_fd()).expect("send fd");
        let fd = recv_fd(&server).expect("recv fd");
        assert_ne!(
            fd,
            file.as_raw_fd(),
            "kernel should install a new descriptor"
        );
        // SAFETY: `fd` is a freshly installed descriptor owned by this test.
        let mut received_file = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
        let mut buf = String::new();
        received_file
            .read_to_string(&mut buf)
            .expect("read passed fd");
        assert!(buf.contains("corsax-netd"));

        send_fd(&client, file.as_raw_fd()).expect("send second fd");
        let fd2 = recv_fd(&server).expect("recv second fd");
        // SAFETY: `fd2` is an owned kernel-installed descriptor.
        drop(unsafe { OwnedFd::from_raw_fd(fd2) });
    }

    #[test]
    fn rejects_wrong_marker_and_eof() {
        let (mut client, server) = UnixStream::pair().expect("uds pair");
        client.write_all(&[0x00]).expect("write bad marker");
        assert!(matches!(
            recv_fd(&server),
            Err(FdPassError::UnexpectedMarker(0))
        ));

        drop(client);
        assert!(matches!(recv_fd(&server), Err(FdPassError::Eof)));
    }

    #[test]
    fn rejects_multiple_fds_and_closes_stray_descriptors() {
        let (client, server) = UnixStream::pair().expect("uds pair");
        let a = File::open("Cargo.toml").expect("open");
        let b = File::open("Cargo.toml").expect("open");
        let fds = [a.as_raw_fd(), b.as_raw_fd()];
        let fd_bytes: Vec<u8> = fds.iter().flat_map(|fd| fd.to_ne_bytes()).collect();
        raw_sendmsg(&client, &[FD_MARKER], &fd_bytes, libc::SCM_RIGHTS).expect("send two fds");
        assert!(matches!(
            recv_fd(&server),
            Err(FdPassError::InvalidCmsgLen { .. })
        ));
    }

    #[test]
    fn rejects_wrong_cmsg_type() {
        let (client, server) = UnixStream::pair().expect("uds pair");
        // Both ends need SO_PASSCRED for the kernel to deliver SCM_CREDENTIALS.
        enable_passcred(&client);
        enable_passcred(&server);
        // A valid SCM_CREDENTIALS cmsg carries ucred data and no file descriptor.
        // SAFETY: getpid(2), getuid(2), and getgid(2) have no preconditions.
        let (pid, uid, gid) = unsafe { (libc::getpid(), libc::getuid(), libc::getgid()) };
        let cred = libc::ucred { pid, uid, gid };
        // SAFETY: `cred` is a live initialized `ucred`, and the slice covers
        // exactly its bytes for the duration of this call.
        let cred_bytes = unsafe {
            std::slice::from_raw_parts(
                (&cred as *const libc::ucred).cast::<u8>(),
                mem::size_of::<libc::ucred>(),
            )
        };
        raw_sendmsg(&client, &[FD_MARKER], cred_bytes, libc::SCM_CREDENTIALS)
            .expect("send SCM_CREDENTIALS");
        let err = recv_fd(&server).expect_err("must reject");
        assert!(
            matches!(err, FdPassError::UnexpectedCmsg(_, _)),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn rejects_truncated_control_data() {
        let (client, server) = UnixStream::pair().expect("uds pair");
        // recv_fd allocates 4 cmsg slots; 8 fds overflow the control buffer.
        let files: Vec<File> = (0..8)
            .map(|_| File::open("Cargo.toml").expect("open"))
            .collect();
        let fds: Vec<RawFd> = files.iter().map(AsRawFd::as_raw_fd).collect();
        let fd_bytes: Vec<u8> = fds.iter().flat_map(|fd| fd.to_ne_bytes()).collect();
        raw_sendmsg(&client, &[FD_MARKER], &fd_bytes, libc::SCM_RIGHTS).expect("send 8 fds");
        assert!(matches!(
            recv_fd(&server),
            Err(FdPassError::ControlTruncated(_))
        ));
    }

    #[test]
    fn rejects_negative_fd_on_send() {
        let (client, _server) = UnixStream::pair().expect("uds pair");
        assert!(matches!(
            send_fd(&client, -1),
            Err(FdPassError::InvalidFd(-1))
        ));
    }
}
