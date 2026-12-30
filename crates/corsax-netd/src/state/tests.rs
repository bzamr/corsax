use super::*;
use crate::protocol::{Ipv4Prefix, Priority};
use std::net::Ipv4Addr;

fn sample_state() -> StateRecord {
    let mark = BypassMark::new(0x00c0_ffee).expect("valid mark");
    StateRecord {
        ifname: IfName::new("corsax0").expect("valid ifname"),
        table_id: TableId::new(520).expect("valid table"),
        priorities: Priorities::from_base(Priority::new(1000).expect("valid priority"))
            .expect("valid tiers"),
        fwmark: mark,
        bypass: Some(BypassSelector::Fwmark(mark)),
        pid: 4242,
        teardown_policy: TeardownPolicy::CleanAll,
    }
}

fn test_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "corsax-netd-state-test-{}-{name}",
        std::process::id()
    ))
}

#[test]
fn atomic_write_read_remove_roundtrip() {
    let dir = test_path("roundtrip");
    let path = dir.join("nested").join("state.json");
    let _ = fs::remove_dir_all(&dir);
    let record = sample_state();

    assert_eq!(read_state(&path).expect("read missing"), None);
    write_atomic(&path, &record).expect("write");
    assert_eq!(read_state(&path).expect("read"), Some(record.clone()));

    let mut entries: Vec<_> = fs::read_dir(path.parent().expect("parent"))
        .expect("read_dir")
        .map(|e| e.expect("entry").file_name())
        .collect();
    entries.sort();
    assert_eq!(entries, vec![OsString::from("state.json")]);

    let mut replacement = record;
    replacement.table_id = TableId::new(521).expect("valid table");
    replacement.teardown_policy = TeardownPolicy::PreserveBlockRules;
    write_atomic(&path, &replacement).expect("overwrite");
    assert_eq!(read_state(&path).expect("read replaced"), Some(replacement));

    remove_state(&path).expect("remove");
    remove_state(&path).expect("idempotent remove");
    assert_eq!(read_state(&path).expect("read after remove"), None);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn corrupt_files_are_rejected_without_deletion() {
    let dir = test_path("corrupt");
    let path = dir.join("state.json");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir");

    let valid = serde_json::to_string(&sample_state()).expect("serialize");
    let corrupt_cases = [
            "{not json".to_owned(),
            "[]".to_owned(),
            "null".to_owned(),
            valid.replace("\"table_id\":520", "\"table_id\":254"),
            valid.replace("\"ifname\":\"corsax0\"", "\"ifname\":\"bad/name\""),
            valid.replace("\"pid\":4242", "\"pid\":0"),
            valid.replace("\"high\":1000", "\"high\":999"),
            valid.replace("\"low\":1002", "\"low\":1003"),
            valid.replace(
                "\"bypass\":{\"fwmark\":12648430}",
                "\"bypass\":{\"uid_range\":{\"start\":0,\"end\":10}}",
            ),
            valid.replace(
                "\"bypass\":{\"fwmark\":12648430}",
                "\"bypass\":{\"uid_range\":{\"start\":20,\"end\":10}}",
            ),
            valid.replace(
                "\"bypass\":{\"fwmark\":12648430}",
                "\"bypass\":{\"cgroup_v2\":{\"plugin_pid\":0}}",
            ),
            valid.replace(
                "\"bypass\":{\"fwmark\":12648430}",
                "\"bypass\":{\"fwmark\":7}",
            ),
            r#"{"ifname":"corsax0","table_id":520,"priorities":{"high":1000,"mid":1001,"low":1002},"fwmark":1,"pid":1,"teardown_policy":"clean_all","extra":1}"#.to_owned(),
        ];
    for (i, content) in corrupt_cases.iter().enumerate() {
        fs::write(&path, content).expect("write corrupt");
        assert!(
            matches!(read_state(&path), Err(StateError::Corrupt(_))),
            "corrupt case {i} was accepted: {content}"
        );
        assert_eq!(
            fs::read_to_string(&path).expect("file still present"),
            *content,
            "corrupt case {i} was modified"
        );
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn state_record_serializes_all_fields() {
    let record = sample_state();
    let json = serde_json::to_value(&record).expect("serialize");
    assert_eq!(json["ifname"], "corsax0");
    assert_eq!(json["table_id"], 520);
    assert_eq!(json["fwmark"], 0x00c0_ffee);
    assert_eq!(json["bypass"], serde_json::json!({"fwmark": 0x00c0_ffee}));
    assert_eq!(json["priorities"]["high"], 1000);
    assert_eq!(json["priorities"]["mid"], 1001);
    assert_eq!(json["priorities"]["low"], 1002);
    assert_eq!(json["pid"], 4242);
    assert_eq!(json["teardown_policy"], "clean_all");
    let parsed: StateRecord = serde_json::from_value(json).expect("deserialize");
    assert_eq!(parsed, record);
    assert_eq!(
        serde_json::to_string(&Ipv4Prefix::new(Ipv4Addr::LOCALHOST, 8).expect("prefix"))
            .expect("serialize prefix"),
        r#"{"addr":"127.0.0.1","prefix_len":8}"#
    );
}

#[test]
fn legacy_state_without_bypass_falls_back_to_fwmark() {
    let mut record = sample_state();
    record.bypass = None;
    let json = serde_json::to_value(&record).expect("serialize legacy state");
    assert!(json.get("bypass").is_none(), "legacy bypass omitted");
    let parsed: StateRecord = serde_json::from_value(json).expect("parse legacy state");
    assert_eq!(parsed.bypass, None);
    assert_eq!(
        parsed.bypass_selector(),
        BypassSelector::Fwmark(record.fwmark)
    );

    let mut uid_range = record.clone();
    uid_range.bypass = Some(BypassSelector::uid_range(1000, 1999).expect("valid range"));
    let json = serde_json::to_value(&uid_range).expect("serialize uid state");
    assert_eq!(
        json["bypass"],
        serde_json::json!({"uid_range": {"start": 1000, "end": 1999}})
    );
    let parsed: StateRecord = serde_json::from_value(json).expect("parse uid state");
    assert_eq!(parsed, uid_range);

    let mut cgroup = record;
    cgroup.bypass = Some(BypassSelector::cgroup_v2(777).expect("valid pid"));
    let json = serde_json::to_value(&cgroup).expect("serialize cgroup state");
    assert_eq!(
        json["bypass"],
        serde_json::json!({"cgroup_v2": {"plugin_pid": 777}})
    );
    let parsed: StateRecord = serde_json::from_value(json).expect("parse cgroup state");
    assert_eq!(parsed, cgroup);
}

#[test]
fn corrupt_bypass_selector_is_rejected() {
    for bypass in [
        r#"{"uid_range":{"start":0,"end":1}}"#,
        r#"{"uid_range":{"start":9,"end":1}}"#,
        r#"{"cgroup_v2":{"plugin_pid":0}}"#,
    ] {
        let mut record = sample_state();
        record.bypass = None;
        let mut json = serde_json::to_value(&record).expect("serialize");
        json["bypass"] = serde_json::from_str(bypass).expect("parse bypass json");
        assert!(
            serde_json::from_value::<StateRecord>(json).is_err(),
            "invalid bypass accepted: {bypass}"
        );
    }

    let mut mismatch = sample_state();
    mismatch.bypass = Some(BypassSelector::Fwmark(
        BypassMark::new(7).expect("valid mark"),
    ));
    assert!(matches!(mismatch.validate(), Err(StateError::Corrupt(_))));
}
