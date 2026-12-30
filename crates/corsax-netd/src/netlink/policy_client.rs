//! High-level netlink policy application and cleanup operations.

use std::io;

use netlink_packet_core::{NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP, NLM_F_EXCL};
use netlink_packet_route::route::{
    RouteAttribute, RouteMessage, RouteProtocol, RouteScope, RouteType,
};
use netlink_packet_route::rule::RuleMessage;
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};

use crate::protocol::{BypassMark, BypassSelector, Priorities, TableId};
use crate::system::CleanupMode;

use super::client::Netlink;
use super::policy::{
    RuleSpec, header_table, ignore_missing, route_has_table, rule_message, rule_spec, rule_specs,
    validate_selector,
};

impl Netlink {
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
}
