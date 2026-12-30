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
