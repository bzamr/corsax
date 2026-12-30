//! Direct `NETLINK_ROUTE` operations for TUN links, addresses, rules, and routes.

mod client;
mod policy;
#[path = "netlink/policy_client.rs"]
mod policy_client;

pub use client::Netlink;

#[cfg(test)]
mod tests;
