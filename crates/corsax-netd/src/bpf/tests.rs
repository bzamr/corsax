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
