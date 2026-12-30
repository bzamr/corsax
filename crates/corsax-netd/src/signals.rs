//! Signalfd and poll adapters for the single-threaded daemon loop.

use std::io;
use std::mem;
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
use std::ptr;

use crate::DaemonError;

const SIGNALFD_BUFFER_LEN: usize = 1024;

pub(crate) fn install_signals() -> Result<OwnedFd, DaemonError> {
    // SAFETY: `libc::sigset_t` is a plain C struct; zeroing is a valid initial
    // state and sigemptyset overwrites it before use.
    let mut mask: libc::sigset_t = unsafe { mem::zeroed() };
    // SAFETY: `mask` is a valid, writable sigset_t; sigemptyset/sigaddset only
    // modify it, and pthread_sigmask blocks SIGTERM/SIGINT for this process.
    unsafe {
        libc::sigemptyset(&mut mask);
        libc::sigaddset(&mut mask, libc::SIGTERM);
        libc::sigaddset(&mut mask, libc::SIGINT);
        let rc = libc::pthread_sigmask(libc::SIG_BLOCK, &mask, ptr::null_mut());
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc).into());
        }
        let fd = libc::signalfd(-1, &mask, libc::SFD_NONBLOCK | libc::SFD_CLOEXEC);
        if fd < 0 {
            return Err(io::Error::last_os_error().into());
        }
        // SAFETY: signalfd returned a new owned file descriptor (or -1, checked).
        Ok(OwnedFd::from_raw_fd(fd))
    }
}

pub(crate) fn poll_ready(fds: &[RawFd], timeout: i32) -> io::Result<Vec<bool>> {
    let mut pollfds: Vec<libc::pollfd> = fds
        .iter()
        .map(|&fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        })
        .collect();
    loop {
        // SAFETY: `pollfds` is a valid array of `pollfds.len()` initialized
        // pollfd entries; poll writes only revents within that array.
        let rc =
            unsafe { libc::poll(pollfds.as_mut_ptr(), pollfds.len() as libc::nfds_t, timeout) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        return Ok(pollfds.iter().map(|entry| entry.revents != 0).collect());
    }
}

pub(crate) fn signal_pending(fd: RawFd) -> io::Result<bool> {
    let mut buffer = [0u8; SIGNALFD_BUFFER_LEN];
    loop {
        // SAFETY: `buffer` is a valid writable byte slice of
        // `SIGNALFD_BUFFER_LEN` bytes; read will not write past its end.
        let n = unsafe { libc::read(fd, buffer.as_mut_ptr().cast::<libc::c_void>(), buffer.len()) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == io::ErrorKind::WouldBlock {
                return Ok(false);
            }
            return Err(err);
        }
        return Ok(n > 0);
    }
}
