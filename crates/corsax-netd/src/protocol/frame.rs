//! Length-prefixed framing and trailing-byte validation.

use std::io::{self, Read, Write};
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
#[cfg(target_os = "linux")]
use std::os::unix::net::UnixStream;

use super::{FRAME_HEADER_LEN, ProtocolError};

/// Reads a length-prefixed fixed-size frame, rejecting declared length mismatches
/// and premature EOF.
///
/// # Errors
/// Returns [`ProtocolError`] on I/O failure, length mismatch, or truncation.
pub fn read_frame<const N: usize>(reader: &mut impl Read) -> Result<[u8; N], ProtocolError> {
    let mut header = [0u8; FRAME_HEADER_LEN];
    read_exact_checked(reader, &mut header)?;
    let declared = u32::from_le_bytes(header) as usize;
    if declared != N {
        return Err(ProtocolError::WrongFrameLength {
            expected: N,
            actual: declared,
        });
    }
    let mut payload = [0u8; N];
    read_exact_checked(reader, &mut payload)?;
    Ok(payload)
}

/// Writes a length-prefixed fixed-size frame.
///
/// # Errors
/// Returns [`ProtocolError::Io`] if writing fails.
pub fn write_frame<const N: usize>(
    writer: &mut impl Write,
    payload: &[u8; N],
) -> Result<(), ProtocolError> {
    let declared = u32::try_from(N).map_err(|_| ProtocolError::WrongFrameLength {
        expected: N,
        actual: usize::MAX,
    })?;
    writer.write_all(&declared.to_le_bytes())?;
    writer.write_all(payload)?;
    Ok(())
}

fn read_exact_checked(reader: &mut impl Read, buf: &mut [u8]) -> Result<(), ProtocolError> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => {
                return Err(ProtocolError::Truncated {
                    expected: buf.len(),
                    actual: filled,
                });
            }
            Ok(n) => filled += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(ProtocolError::Io(err)),
        }
    }
    Ok(())
}

/// Rejects any unread bytes waiting on a connected UDS stream after a frame.
///
/// Uses a non-destructive `MSG_PEEK | MSG_DONTWAIT`; a closed peer is not an error.
///
/// # Errors
/// Returns [`ProtocolError::TrailingBytes`] if the peer sent extra bytes, or
/// [`ProtocolError::Io`] on an unexpected socket error.
#[cfg(target_os = "linux")]
pub fn ensure_no_trailing_bytes(stream: &UnixStream) -> Result<(), ProtocolError> {
    let mut byte = [0u8; 1];
    loop {
        // SAFETY: `stream` is a valid connected UDS file descriptor, `byte` is a
        // valid writable 1-byte buffer, and MSG_PEEK | MSG_DONTWAIT neither consumes
        // data nor blocks.
        let n = unsafe {
            libc::recv(
                stream.as_raw_fd(),
                byte.as_mut_ptr().cast::<libc::c_void>(),
                1,
                libc::MSG_PEEK | libc::MSG_DONTWAIT,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == io::ErrorKind::WouldBlock {
                return Ok(());
            }
            return Err(ProtocolError::Io(err));
        }
        return if n == 0 {
            Ok(())
        } else {
            Err(ProtocolError::TrailingBytes)
        };
    }
}
