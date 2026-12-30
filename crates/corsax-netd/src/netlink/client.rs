//! Blocking netlink socket setup and transaction framing.

use std::io;
use std::net::IpAddr;

use netlink_packet_core::{
    NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP, NLM_F_EXCL, NLM_F_REQUEST, NetlinkMessage,
};
use netlink_packet_route::address::{AddressAttribute, AddressMessage};
use netlink_packet_route::link::{LinkAttribute, LinkFlags, LinkMessage};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_ROUTE};

use crate::protocol::Ipv4Prefix;

use super::policy::{ReplyStatus, ignore_missing, parse_reply_packet};

pub struct Netlink {
    pub(super) socket: Socket,
    pub(super) sequence: u32,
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

    pub(super) fn ack(&mut self, message: RouteNetlinkMessage, flags: u16) -> io::Result<()> {
        self.transact(message, flags)?;
        Ok(())
    }

    pub(super) fn transact(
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
