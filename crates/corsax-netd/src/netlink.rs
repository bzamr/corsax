//! Direct `NETLINK_ROUTE` operations for TUN links, addresses, rules, and routes.
//!
//! Uses `netlink-sys` with a blocking socket and `netlink-packet-route` packet
//! types, so the daemon needs no async runtime and never invokes external
//! networking CLIs. Internal operations return `io::Error` so cleanup can
//! match kernel errnos directly.

use std::io;
use std::net::IpAddr;

use netlink_packet_core::{
    NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP, NLM_F_DUMP_INTR, NLM_F_EXCL, NLM_F_REQUEST, NLMSG_ALIGNTO,
    NetlinkMessage, NetlinkPayload,
};
use netlink_packet_route::address::{AddressAttribute, AddressMessage};
use netlink_packet_route::link::{LinkAttribute, LinkFlags, LinkMessage};
use netlink_packet_route::route::{
    RouteAttribute, RouteMessage, RouteProtocol, RouteScope, RouteType,
};
use netlink_packet_route::rule::{RuleAction, RuleAttribute, RuleMessage, RuleUidRange};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_ROUTE};

use crate::protocol::{BypassMark, BypassSelector, Ipv4Prefix, Priorities, TableId};
use crate::system::CleanupMode;

const NLMSG_HEADER_LEN: usize = 16;
const MAIN_TABLE: u32 = 254;

/// Blocking `NETLINK_ROUTE` socket with sequenced request/response transactions.
pub struct Netlink {
    socket: Socket,
    sequence: u32,
}

impl Netlink {
    /// Opens a netlink route socket bound to an auto-assigned port.
    ///
    /// # Errors
    /// Returns an [`io::Error`] if the socket cannot be opened or bound.
    pub fn new() -> io::Result<Self> {
        let mut socket = Socket::new(NETLINK_ROUTE)?;
        socket.bind_auto()?;
        socket.connect(&SocketAddr::new(0, 0))?;
        socket.set_ext_ack(true)?;
        Ok(Self {
            socket,
            sequence: 1,
        })
    }

    /// Finds the kernel interface index for `name`, or `None` if absent.
    ///
    /// # Errors
    /// Returns an [`io::Error`] on dump or decode failure.
    pub fn link_index(&mut self, name: &str) -> io::Result<Option<u32>> {
        let messages = self.transact(
            RouteNetlinkMessage::GetLink(LinkMessage::default()),
            NLM_F_DUMP,
        )?;
        Ok(messages.into_iter().find_map(|msg| match msg {
            RouteNetlinkMessage::NewLink(link)
                if link.attributes.iter().any(
                    |attr| matches!(attr, LinkAttribute::IfName(ifname) if ifname == name),
                ) =>
            {
                Some(link.header.index)
            }
            _ => None,
        }))
    }

    /// Brings the interface `index` up (`IFF_UP`).
    ///
    /// # Errors
    /// Returns an [`io::Error`] if the kernel rejects the update.
    pub fn set_link_up(&mut self, index: u32) -> io::Result<()> {
        let mut link = LinkMessage::default();
        link.header.index = index;
        link.header.flags = LinkFlags::Up;
        link.header.change_mask = LinkFlags::Up;
        self.ack(RouteNetlinkMessage::SetLink(link), NLM_F_ACK)
    }

    /// Deletes the link identified by `name`, ignoring missing links.
    ///
    /// # Errors
    /// Returns an [`io::Error`] on unexpected kernel errors.
    pub fn delete_link(&mut self, name: &str) -> io::Result<()> {
        let Some(index) = self.link_index(name)? else {
            return Ok(());
        };
        let mut link = LinkMessage::default();
        link.header.index = index;
        link.attributes.push(LinkAttribute::IfName(name.to_owned()));
        ignore_missing(self.ack(RouteNetlinkMessage::DelLink(link), NLM_F_ACK))
    }

    /// Assigns an IPv4 address and prefix length to interface `index`.
    ///
    /// # Errors
    /// Returns an [`io::Error`] if the address cannot be added.
    pub fn add_ipv4_address(&mut self, index: u32, prefix: Ipv4Prefix) -> io::Result<()> {
        let addr = IpAddr::V4(prefix.addr());
        let mut msg = AddressMessage::default();
        msg.header.family = AddressFamily::Inet;
        msg.header.prefix_len = prefix.prefix_len().get();
        msg.header.index = index;
        msg.attributes = vec![
            AddressAttribute::Local(addr),
            AddressAttribute::Address(addr),
        ];
        self.ack(
            RouteNetlinkMessage::NewAddress(msg),
            NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        )
    }

    /// Refuses to proceed if any existing rule (either family) uses one of the
    /// three requested priorities.
    ///
    /// # Errors
    /// Returns `EEXIST` when a priority is already occupied.
    pub fn check_rule_priorities(&mut self, priorities: Priorities) -> io::Result<()> {
        let wanted = [
            priorities.high.get(),
            priorities.mid.get(),
            priorities.low.get(),
        ];
        for family in [AddressFamily::Inet, AddressFamily::Inet6] {
            for priority in self.rule_priorities(family)? {
                if wanted.contains(&priority) {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!(
                            "policy rule priority {priority} (family {family:?}) is already in use"
                        ),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Installs the mirrored IPv4/IPv6 three-tier rules and custom table routes.
    ///
    /// Any failure rolls back the rules and custom table routes installed by
    /// this call so the caller never observes a half-applied policy.
    ///
    /// # Errors
    /// Returns an [`io::Error`] on invalid selector, conflict, or kernel rejection.
    pub fn apply_policy(
        &mut self,
        priorities: Priorities,
        table_id: TableId,
        bypass: BypassSelector,
        fwmark: BypassMark,
        tun_index: u32,
    ) -> io::Result<()> {
        validate_selector(bypass)?;
        self.check_rule_priorities(priorities)?;
        let specs = rule_specs(priorities, table_id, bypass, fwmark);
        let mut added_rules: Vec<RuleSpec> = Vec::new();
        let mut added_routes = false;
        let result = (|| -> io::Result<()> {
            for spec in &specs {
                self.add_rule(spec)?;
                added_rules.push(spec.clone());
            }
            self.add_custom_routes(table_id, tun_index)?;
            added_routes = true;
            Ok(())
        })();
        if result.is_err() {
            if added_routes {
                let _ = self.delete_custom_routes(table_id, Some(tun_index), CleanupMode::Full);
            }
            for spec in added_rules.iter().rev() {
                let _ = self.del_rule(spec);
            }
        }
        result
    }

    /// Removes the exact daemon-owned rules and custom table routes.
    ///
    /// Routes are matched against the interface index resolved from `ifname`,
    /// never by guessing from another route's `Oif`. The IPv6 unreachable route
    /// is removed only when `mode` is [`CleanupMode::Full`], because a partial
    /// apply failure may leave a pre-existing unrelated route in the same table.
    ///
    /// Idempotent: ignores missing rules, routes, and links.
    ///
    /// # Errors
    /// Returns an [`io::Error`] on an invalid selector or unexpected kernel error.
    pub fn remove_policy(
        &mut self,
        ifname: &str,
        priorities: Priorities,
        table_id: TableId,
        bypass: BypassSelector,
        fwmark: BypassMark,
        mode: CleanupMode,
    ) -> io::Result<()> {
        validate_selector(bypass)?;
        let specs = rule_specs(priorities, table_id, bypass, fwmark);
        for family in [AddressFamily::Inet, AddressFamily::Inet6] {
            let existing: Vec<RuleSpec> = self
                .rules(family)?
                .into_iter()
                .filter_map(|rule| rule_spec(&rule))
                .collect();
            for spec in specs.iter().filter(|spec| spec.family == family) {
                if existing.iter().any(|candidate| candidate == spec) {
                    ignore_missing(self.del_rule(spec))?;
                }
            }
        }
        let tun_index = self.link_index(ifname)?;
        self.delete_custom_routes(table_id, tun_index, mode)
    }

    fn rule_priorities(&mut self, family: AddressFamily) -> io::Result<Vec<u32>> {
        Ok(self
            .rules(family)?
            .iter()
            .filter_map(rule_spec)
            .map(|spec| spec.priority)
            .collect())
    }

    fn rules(&mut self, family: AddressFamily) -> io::Result<Vec<RuleMessage>> {
        let mut msg = RuleMessage::default();
        msg.header.family = family;
        let replies = self.transact(RouteNetlinkMessage::GetRule(msg), NLM_F_DUMP)?;
        Ok(replies
            .into_iter()
            .filter_map(|reply| match reply {
                RouteNetlinkMessage::NewRule(rule) if rule.header.family == family => Some(rule),
                _ => None,
            })
            .collect())
    }

    fn add_rule(&mut self, spec: &RuleSpec) -> io::Result<()> {
        self.ack(
            RouteNetlinkMessage::NewRule(rule_message(spec)),
            NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        )
    }

    fn del_rule(&mut self, spec: &RuleSpec) -> io::Result<()> {
        self.ack(RouteNetlinkMessage::DelRule(rule_message(spec)), NLM_F_ACK)
    }

    fn add_custom_routes(&mut self, table_id: TableId, tun_index: u32) -> io::Result<()> {
        let flags = NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
        let mut ipv4 = RouteMessage::default();
        ipv4.header.address_family = AddressFamily::Inet;
        ipv4.header.table = header_table(table_id.get());
        ipv4.header.protocol = RouteProtocol::Static;
        ipv4.header.scope = RouteScope::Universe;
        ipv4.header.kind = RouteType::Unicast;
        ipv4.attributes = vec![
            RouteAttribute::Oif(tun_index),
            RouteAttribute::Table(table_id.get()),
        ];
        self.ack(RouteNetlinkMessage::NewRoute(ipv4), flags)?;

        let mut ipv6 = RouteMessage::default();
        ipv6.header.address_family = AddressFamily::Inet6;
        ipv6.header.table = header_table(table_id.get());
        ipv6.header.protocol = RouteProtocol::Static;
        ipv6.header.scope = RouteScope::Universe;
        ipv6.header.kind = RouteType::Unreachable;
        ipv6.attributes = vec![RouteAttribute::Table(table_id.get())];
        if let Err(err) = self.ack(RouteNetlinkMessage::NewRoute(ipv6), flags) {
            let _ = self.delete_route_exact(
                AddressFamily::Inet,
                table_id,
                RouteType::Unicast,
                Some(tun_index),
            );
            return Err(err);
        }
        Ok(())
    }

    fn delete_custom_routes(
        &mut self,
        table_id: TableId,
        tun_index: Option<u32>,
        mode: CleanupMode,
    ) -> io::Result<()> {
        for family in [AddressFamily::Inet, AddressFamily::Inet6] {
            if family == AddressFamily::Inet6 && mode != CleanupMode::Full {
                continue;
            }
            let routes = self.table_routes(family, table_id)?;
            for route in routes {
                if route.header.destination_prefix_length != 0
                    || !route_has_table(&route, table_id.get())
                {
                    continue;
                }
                let expected_kind = if family == AddressFamily::Inet {
                    RouteType::Unicast
                } else {
                    RouteType::Unreachable
                };
                if route.header.kind != expected_kind {
                    continue;
                }
                let oif = route.attributes.iter().find_map(|attr| match attr {
                    RouteAttribute::Oif(index) => Some(*index),
                    _ => None,
                });
                let delete_oif = if family == AddressFamily::Inet {
                    let Some(tun_index) = tun_index else {
                        continue;
                    };
                    if oif != Some(tun_index) {
                        continue;
                    }
                    Some(tun_index)
                } else {
                    None
                };
                self.delete_route_exact(family, table_id, expected_kind, delete_oif)?;
            }
        }
        Ok(())
    }

    fn delete_route_exact(
        &mut self,
        family: AddressFamily,
        table_id: TableId,
        kind: RouteType,
        oif: Option<u32>,
    ) -> io::Result<()> {
        let mut del = RouteMessage::default();
        del.header.address_family = family;
        del.header.table = header_table(table_id.get());
        del.header.protocol = RouteProtocol::Static;
        del.header.scope = RouteScope::Universe;
        del.header.kind = kind;
        del.attributes = vec![RouteAttribute::Table(table_id.get())];
        if let Some(index) = oif {
            del.attributes.push(RouteAttribute::Oif(index));
        }
        ignore_missing(self.ack(RouteNetlinkMessage::DelRoute(del), NLM_F_ACK))
    }

    fn table_routes(
        &mut self,
        family: AddressFamily,
        table_id: TableId,
    ) -> io::Result<Vec<RouteMessage>> {
        let mut msg = RouteMessage::default();
        msg.header.address_family = family;
        msg.header.table = header_table(table_id.get());
        msg.attributes = vec![RouteAttribute::Table(table_id.get())];
        let replies = self.transact(RouteNetlinkMessage::GetRoute(msg), NLM_F_DUMP)?;
        Ok(replies
            .into_iter()
            .filter_map(|reply| match reply {
                RouteNetlinkMessage::NewRoute(route) if route.header.address_family == family => {
                    Some(route)
                }
                _ => None,
            })
            .collect())
    }

    fn ack(&mut self, message: RouteNetlinkMessage, flags: u16) -> io::Result<()> {
        self.transact(message, flags)?;
        Ok(())
    }

    fn transact(
        &mut self,
        payload: RouteNetlinkMessage,
        flags: u16,
    ) -> io::Result<Vec<RouteNetlinkMessage>> {
        let sequence = self.sequence;
        self.sequence = self.sequence.wrapping_add(1).max(1);
        let mut packet = NetlinkMessage::from(payload);
        packet.header.sequence_number = sequence;
        packet.header.flags = NLM_F_REQUEST | flags;
        packet.finalize();
        let mut request = vec![0u8; packet.header.length as usize];
        packet.serialize(&mut request);
        self.socket.send(&request, 0)?;

        let mut replies = Vec::new();
        loop {
            let (received, _addr) = loop {
                match self.socket.recv_from_full() {
                    Ok(reply) => break reply,
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(err) => return Err(err),
                }
            };
            if parse_reply_packet(&received, sequence, &mut replies)? == ReplyStatus::Complete {
                return Ok(replies);
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReplyStatus {
    Continue,
    Complete,
}

fn parse_reply_packet(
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
struct RuleSpec {
    family: AddressFamily,
    priority: u32,
    table: u32,
    fwmark: Option<u32>,
    uid_range: Option<RuleUidRange>,
    suppress_prefixlen: Option<u32>,
}

fn validate_selector(bypass: BypassSelector) -> io::Result<()> {
    bypass
        .validate()
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))
}

fn rule_specs(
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

fn rule_spec(rule: &RuleMessage) -> Option<RuleSpec> {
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

fn rule_message(spec: &RuleSpec) -> RuleMessage {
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

fn route_has_table(route: &RouteMessage, table: u32) -> bool {
    u32::from(route.header.table) == table
        || route
            .attributes
            .iter()
            .any(|attr| matches!(attr, RouteAttribute::Table(value) if *value == table))
}

fn header_table(table: u32) -> u8 {
    u8::try_from(table).unwrap_or(0)
}

fn align_to(value: usize, align: usize) -> usize {
    value.div_ceil(align) * align
}

fn ignore_missing(result: io::Result<()>) -> io::Result<()> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::Priority;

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
        let mut message =
            NetlinkMessage::from(RouteNetlinkMessage::NewLink(LinkMessage::default()));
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
            err.to_string().contains("decode netlink reply")
                || err.to_string().contains("truncated")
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
}
