use std::io;

use netlink_packet_core::{NLM_F_DUMP, NLM_F_DUMP_INTR, NetlinkMessage, NetlinkPayload};
use netlink_packet_route::link::LinkMessage;
use netlink_packet_route::rule::{RuleAction, RuleUidRange};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};

use crate::protocol::{BypassMark, BypassSelector, Priorities, Priority, TableId};

use super::policy::*;

fn specs_with(bypass: BypassSelector, fwmark: BypassMark) -> [RuleSpec; 6] {
    rule_specs(
        Priorities::from_base(Priority::new(1000).expect("valid")).expect("valid"),
        TableId::new(520).expect("valid"),
        bypass,
        fwmark,
    )
}

fn specs() -> [RuleSpec; 6] {
    let fwmark = BypassMark::new(7).expect("valid");
    specs_with(BypassSelector::Fwmark(fwmark), fwmark)
}

#[test]
fn rule_specs_mirror_ipv4_and_ipv6() {
    let all = specs();
    assert_eq!(all.len(), 6);
    for family in [AddressFamily::Inet, AddressFamily::Inet6] {
        let tiers: Vec<_> = all.iter().filter(|s| s.family == family).collect();
        assert_eq!(tiers.len(), 3);
        assert_eq!(tiers[0].priority, 1000);
        assert_eq!(tiers[0].table, MAIN_TABLE);
        assert_eq!(tiers[0].fwmark, Some(7));
        assert_eq!(tiers[0].uid_range, None);
        assert_eq!(tiers[1].priority, 1001);
        assert_eq!(tiers[1].table, MAIN_TABLE);
        assert_eq!(tiers[1].suppress_prefixlen, Some(0));
        assert_eq!(tiers[1].uid_range, None);
        assert_eq!(tiers[2].priority, 1002);
        assert_eq!(tiers[2].table, 520);
        assert_eq!(tiers[2].uid_range, None);
    }
}

#[test]
fn uid_range_selector_replaces_high_tier_fwmark() {
    let fwmark = BypassMark::new(7).expect("valid");
    let bypass = BypassSelector::uid_range(1000, 1999).expect("valid uid range");
    let all = specs_with(bypass, fwmark);
    for spec in &all {
        if spec.priority == 1000 {
            assert_eq!(spec.table, MAIN_TABLE);
            assert_eq!(spec.fwmark, None);
            assert_eq!(
                spec.uid_range,
                Some(RuleUidRange {
                    start: 1000,
                    end: 1999,
                })
            );
        } else {
            assert_eq!(spec.fwmark, None);
            assert_eq!(spec.uid_range, None);
        }
    }
}

#[test]
fn cgroup_v2_selector_uses_request_fwmark_for_high_tier() {
    let fwmark = BypassMark::new(0x00c0_ffee).expect("valid");
    let bypass = BypassSelector::cgroup_v2(4242).expect("valid pid");
    let all = specs_with(bypass, fwmark);
    for spec in all.iter().filter(|spec| spec.priority == 1000) {
        assert_eq!(spec.table, MAIN_TABLE);
        assert_eq!(spec.fwmark, Some(0x00c0_ffee));
        assert_eq!(spec.uid_range, None);
    }
    for spec in all.iter().filter(|spec| spec.priority != 1000) {
        assert_eq!(spec.fwmark, None);
        assert_eq!(spec.uid_range, None);
    }
}

#[test]
fn rule_message_roundtrips_through_rule_spec() {
    let fwmark = BypassMark::new(7).expect("valid");
    let selectors = [
        BypassSelector::Fwmark(fwmark),
        BypassSelector::uid_range(1000, 1999).expect("valid uid range"),
        BypassSelector::cgroup_v2(4242).expect("valid pid"),
    ];
    for bypass in selectors {
        for spec in specs_with(bypass, fwmark) {
            let msg = rule_message(&spec);
            assert_eq!(rule_spec(&msg), Some(spec), "selector {bypass}");
        }
    }
}

#[test]
fn validate_selector_rejects_invalid_selector() {
    let invalid = BypassSelector::UidRange { start: 9, end: 1 };
    let err = validate_selector(invalid).expect_err("invalid selector");
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
}

#[test]
fn parse_rule_spec_ignores_unrelated_actions() {
    let mut msg = rule_message(&specs()[0]);
    msg.header.action = RuleAction::Prohibit;
    assert_eq!(rule_spec(&msg), None);
}

#[test]
fn default_route_attributes_use_unspecified_header_for_high_tables() {
    assert_eq!(header_table(520), 0);
    assert_eq!(header_table(100), 100);
}

fn encode_replies(replies: Vec<NetlinkMessage<RouteNetlinkMessage>>) -> Vec<u8> {
    let mut bytes = Vec::new();
    for mut reply in replies {
        reply.finalize();
        let length = reply.header.length as usize;
        let start = bytes.len();
        bytes.resize(start + length, 0);
        reply.serialize(&mut bytes[start..]);
    }
    bytes
}

fn new_link_reply(sequence: u32, flags: u16) -> NetlinkMessage<RouteNetlinkMessage> {
    let mut message = NetlinkMessage::from(RouteNetlinkMessage::NewLink(LinkMessage::default()));
    message.header.sequence_number = sequence;
    message.header.flags = flags;
    message
}

#[test]
fn reply_packet_rejects_interrupted_dump() {
    let bytes = encode_replies(vec![new_link_reply(7, NLM_F_DUMP | NLM_F_DUMP_INTR)]);
    let mut replies = Vec::new();
    let err = parse_reply_packet(&bytes, 7, &mut replies).expect_err("interrupted dump");
    assert!(err.to_string().contains("interrupted"), "error: {err}");
    assert!(replies.is_empty());
}

#[test]
fn reply_packet_decodes_multiple_messages_in_one_datagram() {
    let bytes = encode_replies(vec![
        new_link_reply(7, NLM_F_DUMP),
        new_link_reply(8, NLM_F_DUMP),
        new_link_reply(7, NLM_F_DUMP),
    ]);
    let mut replies = Vec::new();
    let status = parse_reply_packet(&bytes, 7, &mut replies).expect("decode batch");
    assert_eq!(status, ReplyStatus::Continue);
    assert_eq!(replies.len(), 2);
    assert!(
        replies
            .iter()
            .all(|reply| matches!(reply, RouteNetlinkMessage::NewLink(_)))
    );
}

#[test]
fn reply_packet_rejects_truncated_message() {
    let mut bytes = encode_replies(vec![new_link_reply(7, NLM_F_DUMP)]);
    bytes.pop();
    let mut replies = Vec::new();
    let err = parse_reply_packet(&bytes, 7, &mut replies).expect_err("truncated reply");
    assert!(
        err.to_string().contains("decode netlink reply") || err.to_string().contains("truncated")
    );
}

#[test]
fn reply_packet_decodes_large_multi_message_batch() {
    let messages = (0..1000).map(|_| new_link_reply(11, NLM_F_DUMP)).collect();
    let bytes = encode_replies(messages);
    assert!(
        bytes.len() > 16 * 1024,
        "batch must exceed the old fixed receive buffer, got {} bytes",
        bytes.len()
    );
    let mut replies = Vec::new();
    let status = parse_reply_packet(&bytes, 11, &mut replies).expect("large batch");
    assert_eq!(status, ReplyStatus::Continue);
    assert_eq!(replies.len(), 1000);
}

#[test]
fn reply_packet_completes_on_done() {
    let mut done = new_link_reply(9, NLM_F_DUMP);
    done.payload = NetlinkPayload::Done(netlink_packet_core::DoneMessage::default());
    let bytes = encode_replies(vec![done]);
    let mut replies = Vec::new();
    let status = parse_reply_packet(&bytes, 9, &mut replies).expect("done reply");
    assert_eq!(status, ReplyStatus::Complete);
    assert!(replies.is_empty());
}
