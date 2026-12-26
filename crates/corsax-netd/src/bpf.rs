//! Raw eBPF syscalls for the cgroup v2 socket-mark bypass program.
//!
//! This module talks to `libc::SYS_bpf` directly with `#[repr(C)]` attribute
//! and instruction layouts matching `/usr/include/linux/bpf.h`. It loads a
//! four-instruction `BPF_PROG_TYPE_CGROUP_SOCK` program attached at
//! `BPF_CGROUP_INET_SOCK_CREATE` that sets `ctx->mark` (`struct bpf_sock`
//! offset 16) to the session's bypass fwmark. The returned link fd must stay
//! open for the session; closing it detaches the program automatically.

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};

use crate::protocol::BypassMark;

/// `BPF_PROG_LOAD` command from `enum bpf_cmd`.
const BPF_PROG_LOAD: libc::c_long = 5;
/// `BPF_LINK_CREATE` command from `enum bpf_cmd`.
const BPF_LINK_CREATE: libc::c_long = 28;
/// `BPF_PROG_TYPE_CGROUP_SOCK` from `enum bpf_prog_type`.
const BPF_PROG_TYPE_CGROUP_SOCK: u32 = 9;
/// `BPF_CGROUP_INET_SOCK_CREATE` from `enum bpf_attach_type`.
const BPF_CGROUP_INET_SOCK_CREATE: u32 = 2;
/// Offset of `mark` in `struct bpf_sock`.
const BPF_SOCK_MARK_OFFSET: i16 = 16;
/// `BPF_OBJ_NAME_LEN` from `/usr/include/linux/bpf.h`.
const BPF_OBJ_NAME_LEN: usize = 16;
/// Program name shown by `bpftool`/verifier logs (max 15 bytes plus NUL).
const PROG_NAME: &[u8] = b"corsax_mark";
/// Verifier log buffer allocated only when a load attempt fails.
const VERIFIER_LOG_SIZE: usize = 64 * 1024;

// eBPF opcode encoding pieces from `/usr/include/linux/bpf_common.h` and
// `/usr/include/linux/filter.h`.
const BPF_CLASS_ALU64: u8 = 0x07;
const BPF_CLASS_JMP: u8 = 0x05;
const BPF_CLASS_STX: u8 = 0x03;
const BPF_SIZE_W: u8 = 0x00;
const BPF_MODE_IMM: u8 = 0x00;
const BPF_MODE_MEM: u8 = 0x60;
const BPF_OP_MOV: u8 = 0xb0;
const BPF_OP_EXIT: u8 = 0x90;
const BPF_SRC_K: u8 = 0x00;

/// One `struct bpf_insn` in the instruction array passed to `BPF_PROG_LOAD`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BpfInsn {
    code: u8,
    /// Packed `dst_reg:4` and `src_reg:4` bitfields.
    regs: u8,
    off: i16,
    imm: i32,
}

impl BpfInsn {
    fn mov64_imm(dst: u8, imm: i32) -> Self {
        Self {
            code: BPF_CLASS_ALU64 | BPF_OP_MOV | BPF_SRC_K | BPF_MODE_IMM,
            regs: pack_regs(dst, 0),
            off: 0,
            imm,
        }
    }

    fn stx_w_mem(dst: u8, src: u8, off: i16) -> Self {
        Self {
            code: BPF_CLASS_STX | BPF_MODE_MEM | BPF_SIZE_W,
            regs: pack_regs(dst, src),
            off,
            imm: 0,
        }
    }

    fn exit() -> Self {
        Self {
            code: BPF_CLASS_JMP | BPF_OP_EXIT,
            regs: 0,
            off: 0,
            imm: 0,
        }
    }
}

/// Packs `dst_reg` and `src_reg` into the UAPI `bpf_insn` bitfield byte.
const fn pack_regs(dst: u8, src: u8) -> u8 {
    #[cfg(target_endian = "little")]
    {
        (src << 4) | dst
    }
    #[cfg(target_endian = "big")]
    {
        (dst << 4) | src
    }
}

/// `struct bpf_sock` context field registers for `BPF_PROG_TYPE_CGROUP_SOCK`.
///
/// The program sets `ctx->mark = mark` and returns `1` (allow socket creation):
/// `r2 = mark; *(u32 *)(r1 + 16) = r2; r0 = 1; exit`.
fn program_instructions(mark: BypassMark) -> [BpfInsn; 4] {
    [
        BpfInsn::mov64_imm(2, mark.get() as i32),
        BpfInsn::stx_w_mem(1, 2, BPF_SOCK_MARK_OFFSET),
        BpfInsn::mov64_imm(0, 1),
        BpfInsn::exit(),
    ]
}

/// Prefix of `union bpf_attr` used by `BPF_PROG_LOAD`.
#[repr(C)]
#[derive(Debug)]
struct ProgLoadAttr {
    prog_type: u32,
    insn_cnt: u32,
    insns: u64,
    license: u64,
    log_level: u32,
    log_size: u32,
    log_buf: u64,
    kern_version: u32,
    prog_flags: u32,
    prog_name: [u8; BPF_OBJ_NAME_LEN],
    prog_ifindex: u32,
    expected_attach_type: u32,
}

/// Prefix of `union bpf_attr` used by `BPF_LINK_CREATE`.
#[repr(C)]
#[derive(Debug)]
struct LinkCreateAttr {
    prog_fd: u32,
    target_fd: u32,
    attach_type: u32,
    flags: u32,
}

fn ptr_addr(ptr: *const u8) -> u64 {
    ptr.addr() as u64
}

fn fd_to_u32(fd: RawFd, what: &str) -> io::Result<u32> {
    u32::try_from(fd).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid {what} fd {fd}"),
        )
    })
}

fn sys_bpf_fd(cmd: libc::c_long, attr: &mut impl Sized) -> io::Result<OwnedFd> {
    let size = libc::c_long::try_from(size_of_val(attr)).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "bpf attribute size does not fit c_long",
        )
    })?;
    // SAFETY: `attr` is a valid, uniquely borrowed repr(C) bpf_attr prefix
    // whose size is passed to the kernel; `SYS_bpf` copies at most `size`
    // bytes from it and returns a new fd on success.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            cmd,
            std::ptr::from_mut(attr).cast::<libc::c_void>(),
            size,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    let raw_fd = libc::c_int::try_from(rc).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("bpf returned invalid fd {rc}"),
        )
    })?;
    // SAFETY: a successful bpf(2) command returning an fd belongs to this
    // process and has not been wrapped anywhere else.
    Ok(unsafe { OwnedFd::from_raw_fd(raw_fd) })
}

fn verifier_log_text(log: &[u8]) -> String {
    let end = log.iter().position(|&byte| byte == 0).unwrap_or(log.len());
    String::from_utf8_lossy(&log[..end]).trim().to_owned()
}

fn load_program_with_log(insns: &[BpfInsn], log: Option<&mut [u8]>) -> io::Result<OwnedFd> {
    let (log_level, log_size, log_buf) = if let Some(log) = log {
        let size = u32::try_from(log.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "verifier log buffer too large")
        })?;
        (1u32, size, ptr_addr(log.as_mut_ptr().cast_const()))
    } else {
        (0, 0, 0)
    };
    let insn_count = u32::try_from(insns.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "too many bpf instructions"))?;
    let mut prog_name = [0u8; BPF_OBJ_NAME_LEN];
    prog_name[..PROG_NAME.len()].copy_from_slice(PROG_NAME);
    let mut attr = ProgLoadAttr {
        prog_type: BPF_PROG_TYPE_CGROUP_SOCK,
        insn_cnt: insn_count,
        insns: ptr_addr(insns.as_ptr().cast::<u8>()),
        license: ptr_addr(c"GPL".as_ptr().cast::<u8>()),
        log_level,
        log_size,
        log_buf,
        kern_version: 0,
        prog_flags: 0,
        prog_name,
        prog_ifindex: 0,
        expected_attach_type: BPF_CGROUP_INET_SOCK_CREATE,
    };
    sys_bpf_fd(BPF_PROG_LOAD, &mut attr)
}

/// Loads the long-lived cgroup `sock_create` socket-mark program.
///
/// On failure, retries once with verifier logging enabled so the returned
/// error includes the kernel verifier log when available.
///
/// # Errors
/// Returns an [`io::Error`] from `bpf(2)` or the verifier rejection.
pub fn load_cgroup_sock_program(mark: BypassMark) -> io::Result<OwnedFd> {
    let insns = program_instructions(mark);
    match load_program_with_log(&insns, None) {
        Ok(fd) => Ok(fd),
        Err(first_err) => {
            let mut log = vec![0u8; VERIFIER_LOG_SIZE];
            match load_program_with_log(&insns, Some(&mut log)) {
                Ok(fd) => Ok(fd),
                Err(logged_err) => {
                    let text = verifier_log_text(&log);
                    if text.is_empty() {
                        Err(first_err)
                    } else {
                        Err(io::Error::new(
                            first_err.kind(),
                            format!(
                                "BPF_PROG_LOAD failed: {first_err} \
                                 (logged attempt: {logged_err}); verifier log: {text}"
                            ),
                        ))
                    }
                }
            }
        }
    }
}

/// Attaches `prog_fd` to `cgroup_fd` for `BPF_CGROUP_INET_SOCK_CREATE`.
///
/// The returned link fd owns the attachment. Closing it, or dropping it on
/// daemon exit, detaches the program from the cgroup.
///
/// # Errors
/// Returns an [`io::Error`] from `bpf(2)` if the link cannot be created.
pub fn link_cgroup_sock(prog_fd: BorrowedFd<'_>, cgroup_fd: BorrowedFd<'_>) -> io::Result<OwnedFd> {
    let mut attr = LinkCreateAttr {
        prog_fd: fd_to_u32(prog_fd.as_raw_fd(), "program")?,
        target_fd: fd_to_u32(cgroup_fd.as_raw_fd(), "cgroup")?,
        attach_type: BPF_CGROUP_INET_SOCK_CREATE,
        flags: 0,
    };
    sys_bpf_fd(BPF_LINK_CREATE, &mut attr)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    fn sample_mark() -> BypassMark {
        BypassMark::new(0x00c0_ffee).expect("valid mark")
    }

    #[test]
    fn program_sets_sock_mark_and_allows_creation() {
        let prog = program_instructions(sample_mark());
        assert_eq!(prog.len(), 4);
        assert_eq!(
            prog[0],
            BpfInsn {
                code: 0xb7,
                regs: pack_regs(2, 0),
                off: 0,
                imm: 0x00c0_ffee,
            }
        );
        assert_eq!(
            prog[1],
            BpfInsn {
                code: 0x63,
                regs: pack_regs(1, 2),
                off: 16,
                imm: 0,
            }
        );
        assert_eq!(
            prog[2],
            BpfInsn {
                code: 0xb7,
                regs: pack_regs(0, 0),
                off: 0,
                imm: 1,
            }
        );
        assert_eq!(
            prog[3],
            BpfInsn {
                code: 0x95,
                regs: 0,
                off: 0,
                imm: 0,
            }
        );
    }

    #[test]
    fn program_preserves_high_fwmark_bits() {
        let mark = BypassMark::new(0xdead_beef).expect("valid mark");
        let prog = program_instructions(mark);
        assert_eq!(prog[0].imm as u32, 0xdead_beef);
    }

    #[test]
    fn register_packing_matches_uapi_bitfields() {
        assert_eq!(pack_regs(0, 0), 0);
        assert_eq!(pack_regs(2, 0), 0x02);
        assert_eq!(pack_regs(1, 2), 0x21);
        assert_eq!(pack_regs(10, 1), 0x1a);
        assert_eq!(pack_regs(15, 15), 0xff);
    }

    #[test]
    fn bpf_layout_matches_linux_headers() {
        assert_eq!(BPF_PROG_LOAD, 5);
        assert_eq!(BPF_LINK_CREATE, 28);
        assert_eq!(BPF_PROG_TYPE_CGROUP_SOCK, 9);
        assert_eq!(BPF_CGROUP_INET_SOCK_CREATE, 2);
        assert_eq!(BPF_SOCK_MARK_OFFSET, 16);

        assert_eq!(size_of::<BpfInsn>(), 8);
        assert_eq!(offset_of!(BpfInsn, code), 0);
        assert_eq!(offset_of!(BpfInsn, regs), 1);
        assert_eq!(offset_of!(BpfInsn, off), 2);
        assert_eq!(offset_of!(BpfInsn, imm), 4);

        // Offsets match `union bpf_attr` in /usr/include/linux/bpf.h.
        assert_eq!(size_of::<ProgLoadAttr>(), 72);
        assert_eq!(offset_of!(ProgLoadAttr, prog_type), 0);
        assert_eq!(offset_of!(ProgLoadAttr, insn_cnt), 4);
        assert_eq!(offset_of!(ProgLoadAttr, insns), 8);
        assert_eq!(offset_of!(ProgLoadAttr, license), 16);
        assert_eq!(offset_of!(ProgLoadAttr, log_level), 24);
        assert_eq!(offset_of!(ProgLoadAttr, log_size), 28);
        assert_eq!(offset_of!(ProgLoadAttr, log_buf), 32);
        assert_eq!(offset_of!(ProgLoadAttr, kern_version), 40);
        assert_eq!(offset_of!(ProgLoadAttr, prog_flags), 44);
        assert_eq!(offset_of!(ProgLoadAttr, prog_name), 48);
        assert_eq!(offset_of!(ProgLoadAttr, prog_ifindex), 64);
        assert_eq!(offset_of!(ProgLoadAttr, expected_attach_type), 68);

        assert_eq!(size_of::<LinkCreateAttr>(), 16);
        assert_eq!(offset_of!(LinkCreateAttr, prog_fd), 0);
        assert_eq!(offset_of!(LinkCreateAttr, target_fd), 4);
        assert_eq!(offset_of!(LinkCreateAttr, attach_type), 8);
        assert_eq!(offset_of!(LinkCreateAttr, flags), 12);
    }

    #[test]
    fn verifier_log_text_stops_at_nul() {
        assert_eq!(
            verifier_log_text(b"verifier message\0junk"),
            "verifier message"
        );
        assert_eq!(verifier_log_text(b"\0\0"), "");
        assert_eq!(verifier_log_text(b"no terminator"), "no terminator");
    }
}
