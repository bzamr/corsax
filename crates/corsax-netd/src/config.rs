//! Command-line configuration and peer authorization defaults.

use std::env;
use std::path::PathBuf;

use corsax_netd::{AllowedPeers, DEFAULT_STATE_PATH};

use crate::DaemonError;
use crate::identity::resolve_group_name;

const DEFAULT_SOCKET_PATH: &str = "/run/corsax-netd/netd.sock";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ClientGid {
    Id(u32),
    Name(String),
}

impl ClientGid {
    pub(crate) fn resolve(&self) -> Result<u32, DaemonError> {
        match self {
            Self::Id(gid) => Ok(*gid),
            Self::Name(name) => resolve_group_name(name),
        }
    }

    pub(crate) fn requires_socket_owner(&self) -> bool {
        matches!(self, Self::Name(_))
    }
}

pub(crate) struct Config {
    pub(crate) socket_path: PathBuf,
    pub(crate) state_path: PathBuf,
    pub(crate) client_uid: Option<u32>,
    pub(crate) client_gid: Option<ClientGid>,
}

pub(crate) enum ConfigAction {
    Run(Config),
    Help,
}

impl Config {
    pub(crate) fn parse() -> Result<ConfigAction, DaemonError> {
        Self::parse_from(env::args().skip(1))
    }

    pub(crate) fn parse_from(
        args: impl IntoIterator<Item = String>,
    ) -> Result<ConfigAction, DaemonError> {
        let mut socket_path = PathBuf::from(DEFAULT_SOCKET_PATH);
        let mut state_path = PathBuf::from(DEFAULT_STATE_PATH);
        let mut client_uid = None;
        let mut client_gid = None;
        let mut args = args.into_iter();
        while let Some(arg) = args.next() {
            let mut value = || -> Result<String, DaemonError> {
                args.next()
                    .ok_or_else(|| DaemonError::Message(format!("missing value for {arg}")))
            };
            match arg.as_str() {
                "--socket" => socket_path = PathBuf::from(value()?),
                "--state" => state_path = PathBuf::from(value()?),
                "--client-uid" => {
                    client_uid = Some(value()?.parse().map_err(|_| {
                        DaemonError::Message("--client-uid must be a u32".to_owned())
                    })?);
                }
                "--client-gid" => {
                    let raw = value()?;
                    client_gid = Some(match raw.parse::<u32>() {
                        Ok(gid) => ClientGid::Id(gid),
                        Err(_) => ClientGid::Name(raw),
                    });
                }
                "--help" | "-h" => {
                    println!(
                        "usage: corsax-netd [--socket PATH] [--state PATH] \
                         [--client-uid UID] [--client-gid GID|GROUP]\n\
                         \n\
                         defaults: --socket /run/corsax-netd/netd.sock, \
                         --state /run/corsax-netd/state.json\n\
                         --client-uid/--client-gid authorize matching peers and \
                         set socket owner/group respectively;\n\
                         --client-gid also accepts a group name;\n\
                         with neither flag only root (uid 0) is authorized"
                    );
                    return Ok(ConfigAction::Help);
                }
                other => {
                    return Err(DaemonError::Message(format!("unknown argument {other:?}")));
                }
            }
        }
        Ok(ConfigAction::Run(Self {
            socket_path,
            state_path,
            client_uid,
            client_gid,
        }))
    }

    pub(crate) fn allowed_peers(&self, client_gid: Option<u32>) -> AllowedPeers {
        let mut allowed = AllowedPeers::new();
        if let Some(uid) = self.client_uid {
            allowed.allow_uid(uid);
        }
        if let Some(gid) = client_gid {
            allowed.allow_gid(gid);
        }
        if self.client_uid.is_none() && client_gid.is_none() {
            allowed.allow_uid(0);
        }
        allowed
    }
}
