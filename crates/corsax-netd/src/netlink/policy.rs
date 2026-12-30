//! Netlink reply decoding and exact daemon-owned policy-rule specifications.

use std::io;

use netlink_packet_core::{NLM_F_DUMP_INTR, NLMSG_ALIGNTO, NetlinkMessage, NetlinkPayload};
use netlink_packet_route::route::{RouteAttribute, RouteMessage};
use netlink_packet_route::rule::{RuleAction, RuleAttribute, RuleMessage, RuleUidRange};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};

use crate::protocol::{BypassMark, BypassSelector, Priorities, TableId};

const NLMSG_HEADER_LEN: usize = 16;
pub(crate) const MAIN_TABLE: u32 = 254;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReplyStatus {
    Continue,
    Complete,
}

pub(crate) fn parse_reply_packet(
    bytes: &[u8],
    sequence: u32,
    replies: &mut Vec<RouteNetlinkMessage>,
) -> io::Result<ReplyStatus> {
    let mut offset = 0;
    while offset < bytes.len() {
        let packet = NetlinkMessage::<RouteNetlinkMessage>::deserialize(&bytes[offset..])
            .map_err(|err| io::Error::other(format!("decode netlink reply: {err}")))?;
        let length = usize::try_from(packet.header.length)
            .map_err(|_| io::Error::other("invalid netlink message length".to_owned()))?;
        if length < NLMSG_HEADER_LEN {
            return Err(io::Error::other(format!(
                "invalid netlink message length {length}"
            )));
        }
        let aligned = align_to(length, NLMSG_ALIGNTO as usize);
        if aligned > bytes.len() - offset {
            return Err(io::Error::other("truncated netlink reply batch"));
        }
        offset += aligned;
        if packet.header.sequence_number != sequence {
            continue;
        }
        if packet.header.flags & NLM_F_DUMP_INTR != 0 {
            return Err(io::Error::other("netlink dump interrupted"));
        }
        match packet.payload {
            NetlinkPayload::Error(err) => match err.code {
                Some(code) => {
                    let errno = i32::from(code);
                    return Err(io::Error::from_raw_os_error(errno.abs()));
                }
                None => return Ok(ReplyStatus::Complete),
            },
            NetlinkPayload::Done(_) => return Ok(ReplyStatus::Complete),
            NetlinkPayload::InnerMessage(message) => replies.push(message),
            NetlinkPayload::Noop => {}
            NetlinkPayload::Overrun(_) => {
                return Err(io::Error::other("netlink overrun".to_owned()));
            }
            _ => {}
        }
    }
    Ok(ReplyStatus::Continue)
}

/// Exact attributes of one of the six policy rules owned by the daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RuleSpec {
    pub(crate) family: AddressFamily,
    pub(crate) priority: u32,
    pub(crate) table: u32,
    pub(crate) fwmark: Option<u32>,
    pub(crate) uid_range: Option<RuleUidRange>,
    pub(crate) suppress_prefixlen: Option<u32>,
}

pub(crate) fn validate_selector(bypass: BypassSelector) -> io::Result<()> {
    bypass
        .validate()
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))
}

pub(crate) fn rule_specs(
    priorities: Priorities,
    table_id: TableId,
    bypass: BypassSelector,
    fwmark: BypassMark,
) -> [RuleSpec; 6] {
    let (high_fwmark, high_uid_range) = match bypass {
        BypassSelector::Fwmark(mark) => (Some(mark.get()), None),
        BypassSelector::UidRange { start, end } => (None, Some(RuleUidRange { start, end })),
        BypassSelector::CgroupV2 { .. } => (Some(fwmark.get()), None),
    };
    [AddressFamily::Inet, AddressFamily::Inet6]
        .into_iter()
        .flat_map(|family| {
            [
                RuleSpec {
                    family,
                    priority: priorities.high.get(),
                    table: MAIN_TABLE,
                    fwmark: high_fwmark,
                    uid_range: high_uid_range,
                    suppress_prefixlen: None,
                },
                RuleSpec {
                    family,
                    priority: priorities.mid.get(),
                    table: MAIN_TABLE,
                    fwmark: None,
                    uid_range: None,
                    suppress_prefixlen: Some(0),
                },
                RuleSpec {
                    family,
                    priority: priorities.low.get(),
                    table: table_id.get(),
                    fwmark: None,
                    uid_range: None,
                    suppress_prefixlen: None,
                },
            ]
        })
        .collect::<Vec<_>>()
        .try_into()
        .expect("two families times three tiers")
}

pub(crate) fn rule_spec(rule: &RuleMessage) -> Option<RuleSpec> {
    if rule.header.action != RuleAction::ToTable {
        return None;
    }
    let mut priority = 0;
    let mut table = u32::from(rule.header.table);
    let mut fwmark = None;
    let mut uid_range = None;
    let mut suppress_prefixlen = None;
    for attr in &rule.attributes {
        match attr {
            RuleAttribute::Priority(value) => priority = *value,
            RuleAttribute::Table(value) => table = *value,
            RuleAttribute::FwMark(value) => fwmark = Some(*value),
            RuleAttribute::UidRange(value) => uid_range = Some(*value),
            RuleAttribute::SuppressPrefixLen(value) => {
                // Kernel reports -1 (u32::MAX) when suppression is disabled.
                if *value != u32::MAX {
                    suppress_prefixlen = Some(*value);
                }
            }
            _ => {}
        }
    }
    Some(RuleSpec {
        family: rule.header.family,
        priority,
        table,
        fwmark,
        uid_range,
        suppress_prefixlen,
    })
}

pub(crate) fn rule_message(spec: &RuleSpec) -> RuleMessage {
    let mut attributes = vec![
        RuleAttribute::Priority(spec.priority),
        RuleAttribute::Table(spec.table),
    ];
    if let Some(mark) = spec.fwmark {
        attributes.push(RuleAttribute::FwMark(mark));
    }
    if let Some(range) = spec.uid_range {
        attributes.push(RuleAttribute::UidRange(range));
    }
    if let Some(prefixlen) = spec.suppress_prefixlen {
        attributes.push(RuleAttribute::SuppressPrefixLen(prefixlen));
    }
    let mut msg = RuleMessage::default();
    msg.header.family = spec.family;
    msg.header.table = header_table(spec.table);
    msg.header.action = RuleAction::ToTable;
    msg.attributes = attributes;
    msg
}

pub(crate) fn route_has_table(route: &RouteMessage, table: u32) -> bool {
    u32::from(route.header.table) == table
        || route
            .attributes
            .iter()
            .any(|attr| matches!(attr, RouteAttribute::Table(value) if *value == table))
}

pub(crate) fn header_table(table: u32) -> u8 {
    u8::try_from(table).unwrap_or(0)
}

fn align_to(value: usize, align: usize) -> usize {
    value.div_ceil(align) * align
}

pub(crate) fn ignore_missing(result: io::Result<()>) -> io::Result<()> {
    match result {
        Err(err)
            if matches!(
                err.raw_os_error(),
                Some(libc::ENOENT | libc::ESRCH | libc::ENODEV)
            ) =>
        {
            Ok(())
        }
        other => other,
    }
}
