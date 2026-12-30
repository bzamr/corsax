use super::*;
use std::io::{Cursor, Read, Write};
use std::net::Ipv4Addr;
use std::os::unix::net::UnixStream;

use super::selector::{SELECTOR_CGROUP_V2, SELECTOR_FWMARK, SELECTOR_UID_RANGE};

fn sample_request() -> Request {
    let mark = BypassMark::new(0x00c0_ffee).expect("valid mark");
    Request {
        command: RequestCommand::CreateTun,
        table_id: TableId::new(520).expect("valid table"),
        bypass_mark: mark,
        ifname: IfName::new("corsax0").expect("valid ifname"),
        priorities: Priorities::from_base(Priority::new(1000).expect("valid priority"))
            .expect("valid tiers"),
        tun_prefix: Ipv4Prefix::new(Ipv4Addr::new(10, 20, 30, 1), 24).expect("valid prefix"),
        bypass: BypassSelector::Fwmark(mark),
    }
}

fn request_with_selector(bypass: BypassSelector) -> Request {
    Request {
        bypass,
        ..sample_request()
    }
}

#[test]
fn request_roundtrip_and_fixed_layout() {
    let req = sample_request();
    let bytes = req.encode();
    assert_eq!(bytes.len(), REQUEST_LEN);
    assert_eq!(&bytes[0..8], &MAGIC);
    assert_eq!(&bytes[8..10], &VERSION.to_le_bytes());
    assert_eq!(bytes[11], SELECTOR_FWMARK);
    assert_eq!(&bytes[48..64], &[0; 16]);
    assert_eq!(Request::decode(&bytes).expect("decode"), req);

    let mut stream = Cursor::new(Vec::new());
    req.write_to(&mut stream).expect("write");
    assert_eq!(stream.position() as usize, FRAME_HEADER_LEN + REQUEST_LEN);
    stream.set_position(0);
    assert_eq!(Request::read_from(&mut stream).expect("read"), req);
}

#[test]
fn selector_variants_roundtrip_and_encode_selected_offsets() {
    let cases = [
        (
            BypassSelector::uid_range(1000, 2000).expect("valid uid range"),
            SELECTOR_UID_RANGE,
            {
                let mut data = [0u8; 16];
                data[0..4].copy_from_slice(&1000u32.to_le_bytes());
                data[4..8].copy_from_slice(&2000u32.to_le_bytes());
                data
            },
        ),
        (
            BypassSelector::cgroup_v2(4242).expect("valid pid"),
            SELECTOR_CGROUP_V2,
            {
                let mut data = [0u8; 16];
                data[0..4].copy_from_slice(&4242u32.to_le_bytes());
                data
            },
        ),
    ];
    for (selector, kind, data) in cases {
        let req = request_with_selector(selector);
        let bytes = req.encode();
        assert_eq!(bytes[11], kind, "selector {selector}");
        assert_eq!(&bytes[48..64], &data, "selector {selector}");
        assert_eq!(
            Request::decode(&bytes).expect("decode"),
            req,
            "selector {selector}"
        );

        let mut stream = Cursor::new(Vec::new());
        req.write_to(&mut stream).expect("write");
        stream.set_position(0);
        assert_eq!(
            Request::read_from(&mut stream).expect("read"),
            req,
            "selector {selector}"
        );
    }
}

#[test]
fn request_validation_rejects_conflicting_fwmark_selector() {
    let mut req = sample_request();
    req.bypass = BypassSelector::Fwmark(BypassMark::new(7).expect("valid mark"));
    assert!(matches!(
        req.validate(),
        Err(ValidationError::ConflictingFwmark {
            selector: 7,
            request
        }) if request == 0x00c0_ffee
    ));
    let mut stream = Cursor::new(Vec::new());
    assert!(matches!(
        req.write_to(&mut stream),
        Err(ProtocolError::InvalidValue(
            ValidationError::ConflictingFwmark { .. }
        ))
    ));
    assert!(stream.get_ref().is_empty());
}

#[test]
fn bypass_selector_constructors_and_serde_validate_invariants() {
    assert_eq!(
        BypassSelector::uid_range(0, 1),
        Err(ValidationError::InvalidUidRange { start: 0, end: 1 })
    );
    assert_eq!(
        BypassSelector::uid_range(10, 9),
        Err(ValidationError::InvalidUidRange { start: 10, end: 9 })
    );
    assert_eq!(
        BypassSelector::uid_range(5, 5).expect("single uid"),
        BypassSelector::UidRange { start: 5, end: 5 }
    );
    assert_eq!(
        BypassSelector::cgroup_v2(0),
        Err(ValidationError::ZeroPluginPid)
    );
    assert_eq!(
        BypassSelector::cgroup_v2(1).expect("nonzero pid"),
        BypassSelector::CgroupV2 { plugin_pid: 1 }
    );
    for (selector, invalid) in [
        (
            BypassSelector::Fwmark(BypassMark::new(9).expect("valid mark")),
            r#"{"fwmark":0}"#,
        ),
        (
            BypassSelector::uid_range(1, 2).expect("valid range"),
            r#"{"uid_range":{"start":0,"end":2}}"#,
        ),
        (
            BypassSelector::uid_range(1, 2).expect("valid range"),
            r#"{"uid_range":{"start":3,"end":2}}"#,
        ),
        (
            BypassSelector::cgroup_v2(3).expect("valid pid"),
            r#"{"cgroup_v2":{"plugin_pid":0}}"#,
        ),
    ] {
        let json = serde_json::to_string(&selector).expect("serialize selector");
        assert_eq!(
            serde_json::from_str::<BypassSelector>(&json).expect("deserialize selector"),
            selector
        );
        assert!(
            serde_json::from_str::<BypassSelector>(invalid).is_err(),
            "invalid selector JSON accepted: {invalid}"
        );
    }
}

#[test]
fn response_roundtrip() {
    for resp in [Response::Ok, Response::Error(ResponseErrorCode::Busy)] {
        let bytes = resp.encode();
        assert_eq!(Response::decode(&bytes).expect("decode"), resp);
        let mut stream = Cursor::new(Vec::new());
        resp.write_to(&mut stream).expect("write");
        stream.set_position(0);
        assert_eq!(Response::read_from(&mut stream).expect("read"), resp);
    }
}

#[test]
fn rejects_truncated_oversized_and_trailing_frames() {
    let req = sample_request();
    let payload = req.encode();
    let mut frame = Vec::new();
    frame.extend_from_slice(&(REQUEST_LEN as u32).to_le_bytes());
    frame.extend_from_slice(&payload);

    assert!(matches!(
        Request::read_from(&mut Cursor::new(&frame[..FRAME_HEADER_LEN + 3])),
        Err(ProtocolError::Truncated { .. })
    ));
    assert!(matches!(
        Request::read_from(&mut Cursor::new(&[])),
        Err(ProtocolError::Truncated { .. })
    ));
    assert!(matches!(
        Request::decode(&payload[..REQUEST_LEN - 1]),
        Err(ProtocolError::WrongFrameLength { .. })
    ));
    assert!(matches!(
        Request::decode(&[payload.as_slice(), &[0]].concat()),
        Err(ProtocolError::WrongFrameLength { .. })
    ));
    let mut oversized = (REQUEST_LEN as u32 + 1).to_le_bytes().to_vec();
    oversized.extend_from_slice(&payload);
    oversized.push(0);
    assert!(matches!(
        Request::read_from(&mut Cursor::new(oversized)),
        Err(ProtocolError::WrongFrameLength {
            expected: REQUEST_LEN,
            actual: 65
        })
    ));
    assert!(matches!(
        Response::decode(&[Response::Ok.encode().as_slice(), &[0]].concat()),
        Err(ProtocolError::WrongFrameLength { .. })
    ));
}

#[test]
fn rejects_bad_magic_version_and_command() {
    let mut bytes = sample_request().encode();
    bytes[0] = b'X';
    assert!(matches!(
        Request::decode(&bytes),
        Err(ProtocolError::BadMagic)
    ));

    let mut bytes = sample_request().encode();
    bytes[8..10].copy_from_slice(&1u16.to_le_bytes());
    assert!(matches!(
        Request::decode(&bytes),
        Err(ProtocolError::UnsupportedVersion(1))
    ));

    let mut bytes = sample_request().encode();
    bytes[10] = 99;
    assert!(matches!(
        Request::decode(&bytes),
        Err(ProtocolError::UnknownCommand(99))
    ));

    let mut bytes = sample_request().encode();
    bytes[11] = 99;
    assert!(matches!(
        Request::decode(&bytes),
        Err(ProtocolError::UnknownSelector(99))
    ));

    let mut bytes = Response::Ok.encode();
    bytes[10] = 9;
    assert!(matches!(
        Response::decode(&bytes),
        Err(ProtocolError::UnknownStatus(9))
    ));

    let mut bytes = Response::Error(ResponseErrorCode::Busy).encode();
    bytes[11] = 99;
    assert!(matches!(
        Response::decode(&bytes),
        Err(ProtocolError::UnknownErrorCode(99))
    ));

    let mut bytes = Response::Ok.encode();
    bytes[11] = 1;
    assert!(matches!(
        Response::decode(&bytes),
        Err(ProtocolError::NonZeroReserved)
    ));
}

#[test]
fn rejects_every_nonzero_reserved_byte() {
    let base = sample_request().encode();
    // Fixed reserved slots plus the NUL padding of the 7-byte name "corsax0".
    // Byte 11 is the selector kind; Fwmark selector keeps bytes 48..64 reserved.
    let reserved = [29, 30, 31]
        .into_iter()
        .chain(32 + 7 + 1..48)
        .chain(48..REQUEST_LEN);
    for idx in reserved {
        let mut bytes = base;
        bytes[idx] = 1;
        assert!(
            matches!(Request::decode(&bytes), Err(ProtocolError::NonZeroReserved)),
            "reserved byte at {idx} was accepted"
        );
    }
    // The first padding byte, if nonzero, becomes part of the name and fails
    // name validation rather than padding validation.
    let mut bytes = base;
    bytes[32 + 7] = 1;
    assert!(matches!(
        Request::decode(&bytes),
        Err(ProtocolError::InvalidValue(ValidationError::InvalidIfName))
    ));
    let mut bytes = Response::Ok.encode();
    for idx in 12..RESPONSE_LEN {
        let mut tampered = bytes;
        tampered[idx] = 1;
        assert!(
            matches!(
                Response::decode(&tampered),
                Err(ProtocolError::NonZeroReserved)
            ),
            "response reserved byte at {idx} was accepted"
        );
        bytes = tampered;
    }
}

#[test]
fn rejects_nonzero_selector_tail_bytes_for_every_variant() {
    let uid_request = request_with_selector(BypassSelector::uid_range(1, 2).expect("valid range"));
    let uid_base = uid_request.encode();
    for idx in 56..64 {
        let mut bytes = uid_base;
        bytes[idx] = 1;
        assert!(
            matches!(Request::decode(&bytes), Err(ProtocolError::NonZeroReserved)),
            "uidrange reserved byte at {idx} was accepted"
        );
    }

    let cgroup_request = request_with_selector(BypassSelector::cgroup_v2(42).expect("valid pid"));
    let cgroup_base = cgroup_request.encode();
    for idx in 52..64 {
        let mut bytes = cgroup_base;
        bytes[idx] = 1;
        assert!(
            matches!(Request::decode(&bytes), Err(ProtocolError::NonZeroReserved)),
            "cgroup reserved byte at {idx} was accepted"
        );
    }
}

#[test]
fn rejects_invalid_typed_field_values() {
    let base = sample_request().encode();
    let mut cases: Vec<(usize, Vec<u8>)> = Vec::new();
    for table in [0u32, 253, 254, 255] {
        cases.push((12, table.to_le_bytes().to_vec()));
    }
    cases.push((16, 0u32.to_le_bytes().to_vec()));
    for priority in [0u32, 999, u32::MAX, u32::MAX - 1] {
        cases.push((20, priority.to_le_bytes().to_vec()));
    }
    cases.push((28, 33u8.to_le_bytes().to_vec()));

    // Selector-specific invalid values.
    let uid_base =
        request_with_selector(BypassSelector::uid_range(1, 2).expect("valid uid range")).encode();
    for (offset, replacement) in [
        (48, 0u32.to_le_bytes().to_vec()),
        (48, 10u32.to_le_bytes().to_vec()),
        (52, 0u32.to_le_bytes().to_vec()),
    ] {
        let mut bytes = uid_base;
        bytes[offset..offset + replacement.len()].copy_from_slice(&replacement);
        assert!(
            matches!(Request::decode(&bytes), Err(ProtocolError::InvalidValue(_))),
            "invalid uidrange field at offset {offset} was accepted"
        );
    }
    let mut bytes = uid_base;
    bytes[48..52].copy_from_slice(&5u32.to_le_bytes());
    bytes[52..56].copy_from_slice(&5u32.to_le_bytes());
    assert!(
        Request::decode(&bytes).is_ok(),
        "single-uid range must be accepted"
    );

    let mut bytes =
        request_with_selector(BypassSelector::cgroup_v2(1).expect("valid plugin pid")).encode();
    bytes[48..52].copy_from_slice(&0u32.to_le_bytes());
    assert!(matches!(
        Request::decode(&bytes),
        Err(ProtocolError::InvalidValue(ValidationError::ZeroPluginPid))
    ));

    for (offset, replacement) in cases {
        let mut bytes = base;
        bytes[offset..offset + replacement.len()].copy_from_slice(&replacement);
        assert!(
            matches!(Request::decode(&bytes), Err(ProtocolError::InvalidValue(_))),
            "invalid field at offset {offset} was accepted"
        );
    }
}

#[test]
fn rejects_invalid_ifname_bytes() {
    let base = sample_request().encode();
    let mut bytes = base;
    bytes[32..48].fill(b'a');
    assert!(matches!(
        Request::decode(&bytes),
        Err(ProtocolError::InvalidValue(ValidationError::InvalidIfName))
    ));

    for bad in [
        "",
        "corsax/0",
        "corsax 0",
        "corsax:0",
        "corsax\n0",
        "corsax\0x",
        "corsax\u{00e9}",
        "1234567890123456",
        "..",
    ] {
        assert_eq!(
            IfName::new(bad),
            Err(ValidationError::InvalidIfName),
            "accepted invalid interface name {bad:?}"
        );
    }
    assert_eq!(IfName::new("corsax0").expect("valid").as_str(), "corsax0");
}

#[test]
fn typed_newtypes_enforce_invariants() {
    assert_eq!(TableId::new(1).map(TableId::get), Ok(1));
    assert_eq!(TableId::new(252).map(TableId::get), Ok(252));
    assert_eq!(TableId::new(256).map(TableId::get), Ok(256));
    assert_eq!(TableId::new(u32::MAX).map(TableId::get), Ok(u32::MAX));
    for reserved in [0, 253, 254, 255] {
        assert_eq!(
            TableId::new(reserved),
            Err(ValidationError::ReservedTableId(reserved))
        );
    }
    assert_eq!(BypassMark::new(0), Err(ValidationError::ZeroBypassMark));
    assert_eq!(BypassMark::new(1).map(BypassMark::get), Ok(1));
    assert_eq!(
        Priority::new(999),
        Err(ValidationError::InvalidPriorityBase(999))
    );
    assert_eq!(Priority::new(1000).map(Priority::get), Ok(1000));
    assert_eq!(PrefixLen::new(32).map(PrefixLen::get), Ok(32));
    assert_eq!(
        PrefixLen::new(33),
        Err(ValidationError::InvalidPrefixLen(33))
    );
}

#[test]
fn priorities_are_consecutive_and_serde_validated() {
    let priorities =
        Priorities::from_base(Priority::new(1000).expect("valid")).expect("valid tiers");
    assert_eq!(
        (
            priorities.high.get(),
            priorities.mid.get(),
            priorities.low.get()
        ),
        (1000, 1001, 1002)
    );
    assert!(priorities.is_consecutive());
    assert!(Priorities::from_base(Priority::new(u32::MAX).expect(">= 1000")).is_err());

    let json = serde_json::to_string(&priorities).expect("serialize");
    let decoded: Priorities = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(decoded, priorities);
    assert!(
        serde_json::from_str::<Priorities>(r#"{"high":1000,"mid":1002,"low":1003}"#).is_ok()
            && !serde_json::from_str::<Priorities>(r#"{"high":1000,"mid":1002,"low":1003}"#)
                .expect("parse")
                .is_consecutive()
    );
    assert!(serde_json::from_str::<TableId>("254").is_err());
    assert!(serde_json::from_str::<BypassMark>("0").is_err());
    assert!(serde_json::from_str::<IfName>(r#""bad/name""#).is_err());
    assert!(serde_json::from_str::<PrefixLen>("33").is_err());
}

#[test]
fn trailing_bytes_rejected_on_uds_stream() {
    let (mut client, mut server) = UnixStream::pair().expect("uds pair");
    let mut frame = Vec::new();
    frame.extend_from_slice(&(REQUEST_LEN as u32).to_le_bytes());
    frame.extend_from_slice(&sample_request().encode());
    client.write_all(&frame).expect("send frame");
    assert_eq!(
        Request::read_from(&mut server).expect("read"),
        sample_request()
    );
    assert!(ensure_no_trailing_bytes(&server).is_ok());

    client.write_all(b"x").expect("send trailing byte");
    assert!(matches!(
        ensure_no_trailing_bytes(&server),
        Err(ProtocolError::TrailingBytes)
    ));
    // MSG_PEEK is non-destructive; draining the byte clears the condition.
    assert!(matches!(
        ensure_no_trailing_bytes(&server),
        Err(ProtocolError::TrailingBytes)
    ));
    let mut drain = [0u8; 1];
    server.read_exact(&mut drain).expect("drain trailing byte");
    assert_eq!(drain, [b'x']);
    assert!(ensure_no_trailing_bytes(&server).is_ok());
}
