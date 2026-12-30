//! Fixed-layout request and response messages.

use std::io::{Read, Write};
use std::net::Ipv4Addr;

use super::frame::{read_frame, write_frame};
use super::mark::{BypassMark, TableId};
use super::net::{IfName, Ipv4Prefix};
use super::priority::{Priorities, Priority};
use super::selector::{BypassSelector, decode_selector};
use super::{
    MAGIC, ProtocolError, REQUEST_LEN, RESPONSE_LEN, RequestCommand, ResponseErrorCode, VERSION,
    ValidationError,
};

/// A fully validated request to create the TUN device and policy routing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// Command tag; only [`RequestCommand::CreateTun`] exists in MVP.
    pub command: RequestCommand,
    /// Custom routing table id for `0.0.0.0/0 dev <ifname>`.
    pub table_id: TableId,
    /// Nonzero fwmark used by `Fwmark` and `CgroupV2` bypass selectors.
    pub bypass_mark: BypassMark,
    /// TUN interface name.
    pub ifname: IfName,
    /// Consecutive priorities for the three policy tiers.
    pub priorities: Priorities,
    /// IPv4 address and prefix assigned to the TUN interface.
    pub tun_prefix: Ipv4Prefix,
    /// Validated high-priority bypass selector.
    pub bypass: BypassSelector,
}

impl Request {
    /// Checks cross-field invariants not enforced by the field newtypes.
    ///
    /// # Errors
    /// Returns selector validation errors and [`ValidationError::ConflictingFwmark`]
    /// when a `Fwmark` selector disagrees with [`Self::bypass_mark`].
    pub fn validate(&self) -> Result<(), ValidationError> {
        self.bypass.validate()?;
        if let BypassSelector::Fwmark(mark) = self.bypass
            && mark != self.bypass_mark
        {
            return Err(ValidationError::ConflictingFwmark {
                selector: mark.get(),
                request: self.bypass_mark.get(),
            });
        }
        Ok(())
    }

    /// Encodes the request into an exact-size payload with zeroed reserved bytes.
    ///
    /// Call [`Self::validate`] first; malformed selector variants are rejected by
    /// [`Self::write_to`].
    #[must_use]
    pub fn encode(&self) -> [u8; REQUEST_LEN] {
        let mut buf = [0u8; REQUEST_LEN];
        buf[0..8].copy_from_slice(&MAGIC);
        buf[8..10].copy_from_slice(&VERSION.to_le_bytes());
        buf[10] = self.command as u8;
        buf[11] = self.bypass.kind_tag();
        buf[12..16].copy_from_slice(&self.table_id.get().to_le_bytes());
        buf[16..20].copy_from_slice(&self.bypass_mark.get().to_le_bytes());
        buf[20..24].copy_from_slice(&self.priorities.base().get().to_le_bytes());
        buf[24..28].copy_from_slice(&self.tun_prefix.addr().octets());
        buf[28] = self.tun_prefix.prefix_len().get();
        let name = self.ifname.as_bytes();
        buf[32..32 + name.len()].copy_from_slice(name);
        match self.bypass {
            BypassSelector::Fwmark(_) => {}
            BypassSelector::UidRange { start, end } => {
                buf[48..52].copy_from_slice(&start.to_le_bytes());
                buf[52..56].copy_from_slice(&end.to_le_bytes());
            }
            BypassSelector::CgroupV2 { plugin_pid } => {
                buf[48..52].copy_from_slice(&plugin_pid.to_le_bytes());
            }
        }
        buf
    }

    /// Strictly decodes an exact-size payload.
    ///
    /// # Errors
    /// Returns [`ProtocolError`] on wrong length, bad magic/version/tag, nonzero
    /// reserved bytes, or any invalid field value.
    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != REQUEST_LEN {
            return Err(ProtocolError::WrongFrameLength {
                expected: REQUEST_LEN,
                actual: bytes.len(),
            });
        }
        if bytes[0..8] != MAGIC {
            return Err(ProtocolError::BadMagic);
        }
        let version = u16::from_le_bytes([bytes[8], bytes[9]]);
        if version != VERSION {
            return Err(ProtocolError::UnsupportedVersion(version));
        }
        let command = RequestCommand::try_from(bytes[10])?;
        if bytes[29..32] != [0, 0, 0] {
            return Err(ProtocolError::NonZeroReserved);
        }
        let table_id = TableId::new(u32::from_le_bytes(
            bytes[12..16].try_into().expect("4 bytes"),
        ))?;
        let bypass_mark = BypassMark::new(u32::from_le_bytes(
            bytes[16..20].try_into().expect("4 bytes"),
        ))?;
        let base = Priority::new(u32::from_le_bytes(
            bytes[20..24].try_into().expect("4 bytes"),
        ))?;
        let priorities = Priorities::from_base(base)?;
        let addr = Ipv4Addr::new(bytes[24], bytes[25], bytes[26], bytes[27]);
        let tun_prefix = Ipv4Prefix::new(addr, bytes[28])?;
        let name_end = bytes[32..48]
            .iter()
            .position(|&b| b == 0)
            .ok_or(ValidationError::InvalidIfName)?;
        if bytes[32 + name_end + 1..48].iter().any(|&b| b != 0) {
            return Err(ProtocolError::NonZeroReserved);
        }
        let ifname = IfName::new(
            std::str::from_utf8(&bytes[32..32 + name_end])
                .map_err(|_| ValidationError::InvalidIfName)?,
        )?;
        let bypass = decode_selector(bytes[11], bypass_mark, &bytes[48..64])?;
        let request = Self {
            command,
            table_id,
            bypass_mark,
            ifname,
            priorities,
            tun_prefix,
            bypass,
        };
        request.validate()?;
        Ok(request)
    }

    /// Reads one framed request from `reader`.
    ///
    /// Trailing bytes remain in the stream; callers must check for them with
    /// [`ensure_no_trailing_bytes`] before acting on the request.
    ///
    /// # Errors
    /// Returns [`ProtocolError`] on I/O failure, wrong length, truncation, or
    /// invalid payload contents.
    pub fn read_from(reader: &mut impl Read) -> Result<Self, ProtocolError> {
        Self::decode(&read_frame::<REQUEST_LEN>(reader)?)
    }

    /// Writes one framed request to `writer`.
    ///
    /// # Errors
    /// Returns [`ProtocolError::Io`] if writing fails, or
    /// [`ProtocolError::InvalidValue`] if a cross-field invariant fails.
    pub fn write_to(&self, writer: &mut impl Write) -> Result<(), ProtocolError> {
        self.validate()?;
        write_frame(writer, &self.encode())
    }
}

/// Result of a request; `Ok` carries a TUN fd via `SCM_RIGHTS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Response {
    /// TUN fd was created and passed via `SCM_RIGHTS`.
    Ok,
    /// Request rejected with the given machine-readable reason.
    Error(ResponseErrorCode),
}

impl Response {
    /// Encodes the response into an exact-size payload with zeroed reserved bytes.
    #[must_use]
    pub fn encode(&self) -> [u8; RESPONSE_LEN] {
        let mut buf = [0u8; RESPONSE_LEN];
        buf[0..8].copy_from_slice(&MAGIC);
        buf[8..10].copy_from_slice(&VERSION.to_le_bytes());
        match self {
            Self::Ok => buf[10] = 1,
            Self::Error(code) => {
                buf[10] = 2;
                buf[11] = *code as u8;
            }
        }
        buf
    }

    /// Strictly decodes an exact-size payload.
    ///
    /// # Errors
    /// Returns [`ProtocolError`] on wrong length, bad magic/version, unknown
    /// status/code, or nonzero reserved bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != RESPONSE_LEN {
            return Err(ProtocolError::WrongFrameLength {
                expected: RESPONSE_LEN,
                actual: bytes.len(),
            });
        }
        if bytes[0..8] != MAGIC {
            return Err(ProtocolError::BadMagic);
        }
        let version = u16::from_le_bytes([bytes[8], bytes[9]]);
        if version != VERSION {
            return Err(ProtocolError::UnsupportedVersion(version));
        }
        if bytes[12..16] != [0; 4] {
            return Err(ProtocolError::NonZeroReserved);
        }
        match bytes[10] {
            1 => {
                if bytes[11] != 0 {
                    return Err(ProtocolError::NonZeroReserved);
                }
                Ok(Self::Ok)
            }
            2 => Ok(Self::Error(ResponseErrorCode::try_from(bytes[11])?)),
            other => Err(ProtocolError::UnknownStatus(other)),
        }
    }

    /// Reads one framed response from `reader`.
    ///
    /// # Errors
    /// Returns [`ProtocolError`] on I/O failure, wrong length, truncation, or
    /// invalid payload contents.
    pub fn read_from(reader: &mut impl Read) -> Result<Self, ProtocolError> {
        Self::decode(&read_frame::<RESPONSE_LEN>(reader)?)
    }

    /// Writes one framed response to `writer`.
    ///
    /// # Errors
    /// Returns [`ProtocolError::Io`] if writing fails.
    pub fn write_to(&self, writer: &mut impl Write) -> Result<(), ProtocolError> {
        write_frame(writer, &self.encode())
    }
}
