//! Strictly validated, fixed-layout versioned IPC messages for `corsax-netd`.
//!
//! Every frame is a 4-byte little-endian payload length followed by an exact-size
//! payload. All reserved bytes must be zero, and all fields are checked before a
//! message becomes a typed value.

use std::fmt;
use std::io::{self, Read, Write};
use std::net::Ipv4Addr;
use std::num::NonZeroU32;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// Magic bytes at the start of every payload.
pub const MAGIC: [u8; 8] = *b"CORSXND\0";
/// Wire protocol version implemented by this crate.
pub const VERSION: u16 = 2;
/// Length-prefix size in bytes (u32 little-endian payload length).
pub const FRAME_HEADER_LEN: usize = 4;
/// Exact request payload length in bytes.
pub const REQUEST_LEN: usize = 64;
/// Exact response payload length in bytes.
pub const RESPONSE_LEN: usize = 16;
/// Minimum allowed priority for the first policy routing rule.
pub const MIN_PRIORITY: u32 = 1000;
/// Linux `IFNAMSIZ`, including the terminating NUL byte.
pub const IFNAMSIZ: usize = 16;
/// Number of policy routing tiers (bypass, suppress default, custom table).
pub const POLICY_TIERS: usize = 3;

/// Validation failure for a single semantic field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ValidationError {
    /// Table id is zero or one of the reserved kernel tables (253, 254, 255).
    #[error("table id {0} is zero or reserved")]
    ReservedTableId(u32),
    /// Bypass fwmark must be nonzero.
    #[error("bypass fwmark must be nonzero")]
    ZeroBypassMark,
    /// Priority base must be at least 1000 and allow three consecutive tiers.
    #[error("priority base {0} is below 1000 or overflows three tiers")]
    InvalidPriorityBase(u32),
    /// Interface name is empty, too long, or contains disallowed characters.
    #[error("interface name must be 1..=15 bytes of [A-Za-z0-9_.-@+]")]
    InvalidIfName,
    /// IPv4 prefix length exceeds 32.
    #[error("IPv4 prefix length {0} exceeds 32")]
    InvalidPrefixLen(u8),
    /// UID range is zero-based or inverted; it must satisfy `1 <= start <= end`.
    #[error("uid range {start}-{end} must satisfy 1 <= start <= end")]
    InvalidUidRange {
        /// First UID in the range.
        start: u32,
        /// Last UID in the range.
        end: u32,
    },
    /// Cgroup v2 plugin pid must be nonzero.
    #[error("cgroup v2 plugin pid must be nonzero")]
    ZeroPluginPid,
    /// The fwmark selector disagrees with the request's fwmark field.
    #[error("bypass selector fwmark {selector} does not match request fwmark {request}")]
    ConflictingFwmark {
        /// Fwmark carried by the selector.
        selector: u32,
        /// Fwmark carried by the request field.
        request: u32,
    },
}

/// Protocol framing or decoding failure.
#[derive(Debug, thiserror::Error)]
pub enum ProtocolError {
    /// An I/O error occurred while reading or writing a frame.
    #[error("ipc i/o failed: {0}")]
    Io(#[from] io::Error),
    /// The declared frame length does not match the expected fixed size.
    #[error("wrong frame length: expected {expected}, got {actual}")]
    WrongFrameLength {
        /// Expected number of payload bytes.
        expected: usize,
        /// Declared number of payload bytes.
        actual: usize,
    },
    /// The peer closed the stream before the frame was complete.
    #[error("truncated frame: expected {expected} bytes, got {actual}")]
    Truncated {
        /// Expected number of bytes.
        expected: usize,
        /// Number of bytes actually read.
        actual: usize,
    },
    /// The magic bytes did not match [`MAGIC`].
    #[error("invalid frame magic")]
    BadMagic,
    /// The protocol version is not supported.
    #[error("unsupported protocol version {0}")]
    UnsupportedVersion(u16),
    /// The command tag is not known.
    #[error("unknown command tag {0}")]
    UnknownCommand(u8),
    /// The bypass selector tag is not known.
    #[error("unknown bypass selector tag {0}")]
    UnknownSelector(u8),
    /// The response status is not known.
    #[error("unknown response status {0}")]
    UnknownStatus(u8),
    /// The response error code is not known or is invalid for the status.
    #[error("unknown response error code {0}")]
    UnknownErrorCode(u8),
    /// One or more reserved bytes were nonzero.
    #[error("reserved bytes must be zero")]
    NonZeroReserved,
    /// Extra bytes were present on the stream after the complete frame.
    #[error("trailing bytes after frame")]
    TrailingBytes,
    /// A typed field failed semantic validation.
    #[error(transparent)]
    InvalidValue(#[from] ValidationError),
}

/// Request command tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RequestCommand {
    /// Create the TUN device and install the policy routing rules.
    CreateTun = 1,
}

impl TryFrom<u8> for RequestCommand {
    type Error = ProtocolError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::CreateTun),
            other => Err(ProtocolError::UnknownCommand(other)),
        }
    }
}

/// Machine-readable response error reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ResponseErrorCode {
    /// Peer credentials were not authorized.
    Unauthorized = 1,
    /// Request fields or framing were invalid.
    InvalidRequest = 2,
    /// Protocol version was not supported.
    UnsupportedVersion = 3,
    /// Another client already owns an active TUN session.
    Busy = 4,
    /// TUN or netlink setup/teardown failed.
    SystemFailure = 5,
}

impl TryFrom<u8> for ResponseErrorCode {
    type Error = ProtocolError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Unauthorized),
            2 => Ok(Self::InvalidRequest),
            3 => Ok(Self::UnsupportedVersion),
            4 => Ok(Self::Busy),
            5 => Ok(Self::SystemFailure),
            other => Err(ProtocolError::UnknownErrorCode(other)),
        }
    }
}

/// Custom Linux routing table id, excluding reserved kernel tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "u32", into = "u32")]
pub struct TableId(u32);

impl TableId {
    /// Validates that `value` is nonzero and not a reserved kernel table.
    ///
    /// # Errors
    /// Returns [`ValidationError::ReservedTableId`] for `0`, `253`, `254`, or `255`.
    pub fn new(value: u32) -> Result<Self, ValidationError> {
        if matches!(value, 0 | 253 | 254 | 255) {
            return Err(ValidationError::ReservedTableId(value));
        }
        Ok(Self(value))
    }

    /// Returns the raw table id.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }
}

impl TryFrom<u32> for TableId {
    type Error = ValidationError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<TableId> for u32 {
    fn from(value: TableId) -> Self {
        value.0
    }
}

impl fmt::Display for TableId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Nonzero fwmark used to select the bypass policy rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "u32", into = "u32")]
pub struct BypassMark(NonZeroU32);

impl BypassMark {
    /// Validates that `value` is nonzero.
    ///
    /// # Errors
    /// Returns [`ValidationError::ZeroBypassMark`] when `value == 0`.
    pub fn new(value: u32) -> Result<Self, ValidationError> {
        NonZeroU32::new(value)
            .map(Self)
            .ok_or(ValidationError::ZeroBypassMark)
    }

    /// Returns the raw fwmark.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0.get()
    }
}

impl TryFrom<u32> for BypassMark {
    type Error = ValidationError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<BypassMark> for u32 {
    fn from(value: BypassMark) -> Self {
        value.0.get()
    }
}

impl fmt::Display for BypassMark {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

const SELECTOR_FWMARK: u8 = 1;
const SELECTOR_UID_RANGE: u8 = 2;
const SELECTOR_CGROUP_V2: u8 = 3;

/// Validated selector for the high-priority bypass rule.
///
/// The selector decides how bypassed plugin traffic is matched before falling
/// through to the mid/low policy tiers. `CgroupV2` still uses the request's
/// nonzero fwmark; the cgroup v2 eBPF program applies it to plugin sockets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "BypassSelectorRepr", into = "BypassSelectorRepr")]
pub enum BypassSelector {
    /// Match packets marked with this nonzero fwmark.
    Fwmark(BypassMark),
    /// Match packets owned by a UID in the inclusive range `start..=end`.
    UidRange {
        /// First UID in the range (`>= 1`).
        start: u32,
        /// Last UID in the range (`>= start`).
        end: u32,
    },
    /// Match plugin traffic marked inside a cgroup v2 socket program.
    CgroupV2 {
        /// Plugin process id to place in the marked cgroup (`>= 1`).
        plugin_pid: u32,
    },
}

impl BypassSelector {
    /// Creates a fwmark selector.
    #[must_use]
    pub const fn fwmark(mark: BypassMark) -> Self {
        Self::Fwmark(mark)
    }

    /// Creates a validated inclusive UID range selector.
    ///
    /// # Errors
    /// Returns [`ValidationError::InvalidUidRange`] unless `1 <= start <= end`.
    pub fn uid_range(start: u32, end: u32) -> Result<Self, ValidationError> {
        Self::check_uid_range(start, end)?;
        Ok(Self::UidRange { start, end })
    }

    /// Creates a validated cgroup v2 selector.
    ///
    /// # Errors
    /// Returns [`ValidationError::ZeroPluginPid`] when `plugin_pid == 0`.
    pub fn cgroup_v2(plugin_pid: u32) -> Result<Self, ValidationError> {
        Self::check_plugin_pid(plugin_pid)?;
        Ok(Self::CgroupV2 { plugin_pid })
    }

    /// Re-checks the selector's variant invariants.
    ///
    /// # Errors
    /// Returns the same validation errors as [`Self::uid_range`] and
    /// [`Self::cgroup_v2`].
    pub fn validate(&self) -> Result<(), ValidationError> {
        match *self {
            Self::Fwmark(_) => Ok(()),
            Self::UidRange { start, end } => Self::check_uid_range(start, end),
            Self::CgroupV2 { plugin_pid } => Self::check_plugin_pid(plugin_pid),
        }
    }

    const fn kind_tag(self) -> u8 {
        match self {
            Self::Fwmark(_) => SELECTOR_FWMARK,
            Self::UidRange { .. } => SELECTOR_UID_RANGE,
            Self::CgroupV2 { .. } => SELECTOR_CGROUP_V2,
        }
    }

    fn check_uid_range(start: u32, end: u32) -> Result<(), ValidationError> {
        if start == 0 || start > end {
            return Err(ValidationError::InvalidUidRange { start, end });
        }
        Ok(())
    }

    fn check_plugin_pid(plugin_pid: u32) -> Result<(), ValidationError> {
        if plugin_pid == 0 {
            return Err(ValidationError::ZeroPluginPid);
        }
        Ok(())
    }
}

impl fmt::Display for BypassSelector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fwmark(mark) => write!(f, "fwmark {mark}"),
            Self::UidRange { start, end } => write!(f, "uidrange {start}-{end}"),
            Self::CgroupV2 { plugin_pid } => write!(f, "cgroup_v2 pid {plugin_pid}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum BypassSelectorRepr {
    Fwmark(BypassMark),
    UidRange {
        start: u32,
        end: u32,
    },
    #[serde(rename = "cgroup_v2")]
    CgroupV2 {
        plugin_pid: u32,
    },
}

impl TryFrom<BypassSelectorRepr> for BypassSelector {
    type Error = ValidationError;

    fn try_from(repr: BypassSelectorRepr) -> Result<Self, Self::Error> {
        match repr {
            BypassSelectorRepr::Fwmark(mark) => Ok(Self::Fwmark(mark)),
            BypassSelectorRepr::UidRange { start, end } => Self::uid_range(start, end),
            BypassSelectorRepr::CgroupV2 { plugin_pid } => Self::cgroup_v2(plugin_pid),
        }
    }
}

impl From<BypassSelector> for BypassSelectorRepr {
    fn from(selector: BypassSelector) -> Self {
        match selector {
            BypassSelector::Fwmark(mark) => Self::Fwmark(mark),
            BypassSelector::UidRange { start, end } => Self::UidRange { start, end },
            BypassSelector::CgroupV2 { plugin_pid } => Self::CgroupV2 { plugin_pid },
        }
    }
}

/// A single policy routing rule priority (>= [`MIN_PRIORITY`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "u32", into = "u32")]
pub struct Priority(u32);

impl Priority {
    /// Validates that `value >= MIN_PRIORITY`.
    ///
    /// # Errors
    /// Returns [`ValidationError::InvalidPriorityBase`] when `value < 1000`.
    pub fn new(value: u32) -> Result<Self, ValidationError> {
        if value < MIN_PRIORITY {
            return Err(ValidationError::InvalidPriorityBase(value));
        }
        Ok(Self(value))
    }

    /// Returns the raw priority.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }
}

impl TryFrom<u32> for Priority {
    type Error = ValidationError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<Priority> for u32 {
    fn from(value: Priority) -> Self {
        value.0
    }
}

impl fmt::Display for Priority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Three consecutive rule priorities derived from one validated base.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Priorities {
    /// High priority: bypass selector looks up `main`.
    pub high: Priority,
    /// Mid priority: `lookup main suppress_prefixlength 0`.
    pub mid: Priority,
    /// Low priority: `lookup <corsax_table>`.
    pub low: Priority,
}

impl Priorities {
    /// Derives the three tiers from `base`, rejecting overflow.
    ///
    /// # Errors
    /// Returns [`ValidationError::InvalidPriorityBase`] if `base < 1000` or
    /// `base + 2` overflows `u32`.
    pub fn from_base(base: Priority) -> Result<Self, ValidationError> {
        let high = base.get();
        let mid = high
            .checked_add(1)
            .ok_or(ValidationError::InvalidPriorityBase(high))?;
        let low = mid
            .checked_add(1)
            .ok_or(ValidationError::InvalidPriorityBase(high))?;
        Ok(Self {
            high: Priority(high),
            mid: Priority(mid),
            low: Priority(low),
        })
    }

    /// Returns the base (high) priority.
    #[must_use]
    pub const fn base(&self) -> Priority {
        self.high
    }

    /// Checks that the tiers are exactly `base`, `base + 1`, `base + 2`.
    #[must_use]
    pub fn is_consecutive(&self) -> bool {
        self.mid
            .get()
            .checked_sub(self.high.get())
            .is_some_and(|d| d == 1)
            && self
                .low
                .get()
                .checked_sub(self.mid.get())
                .is_some_and(|d| d == 1)
    }
}

/// Interface name constrained to valid Linux `IFNAMSIZ` ASCII characters.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct IfName(String);

impl IfName {
    /// Validates an interface name: 1..=15 bytes from `[A-Za-z0-9_.-@+]`.
    ///
    /// Path separators, control characters, whitespace, non-ASCII bytes, NUL,
    /// and colons are rejected so the name can never be abused by CLI tools or
    /// netlink consumers.
    ///
    /// # Errors
    /// Returns [`ValidationError::InvalidIfName`] if validation fails.
    pub fn new(name: &str) -> Result<Self, ValidationError> {
        if name.is_empty() || name.len() >= IFNAMSIZ || name.starts_with('.') {
            return Err(ValidationError::InvalidIfName);
        }
        if !name.bytes().all(|b| {
            matches!(
                b,
                b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'-' | b'.' | b'@' | b'+'
            )
        }) {
            return Err(ValidationError::InvalidIfName);
        }
        Ok(Self(name.to_owned()))
    }

    /// Returns the interface name as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the validated ASCII bytes of the interface name.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl TryFrom<&str> for IfName {
    type Error = ValidationError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl TryFrom<String> for IfName {
    type Error = ValidationError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(&value)
    }
}

impl FromStr for IfName {
    type Err = ValidationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

impl From<IfName> for String {
    fn from(value: IfName) -> Self {
        value.0
    }
}

impl fmt::Display for IfName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated IPv4 prefix length (0..=32).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "u8", into = "u8")]
pub struct PrefixLen(u8);

impl PrefixLen {
    /// Validates that `value <= 32`.
    ///
    /// # Errors
    /// Returns [`ValidationError::InvalidPrefixLen`] for values above 32.
    pub fn new(value: u8) -> Result<Self, ValidationError> {
        if value > 32 {
            return Err(ValidationError::InvalidPrefixLen(value));
        }
        Ok(Self(value))
    }

    /// Returns the raw prefix length.
    #[must_use]
    pub const fn get(self) -> u8 {
        self.0
    }
}

impl TryFrom<u8> for PrefixLen {
    type Error = ValidationError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<PrefixLen> for u8 {
    fn from(value: PrefixLen) -> Self {
        value.0
    }
}

impl fmt::Display for PrefixLen {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// IPv4 address and prefix length for the TUN interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ipv4Prefix {
    addr: Ipv4Addr,
    prefix_len: PrefixLen,
}

impl Ipv4Prefix {
    /// Creates a validated IPv4 prefix.
    ///
    /// # Errors
    /// Returns [`ValidationError::InvalidPrefixLen`] if `prefix_len > 32`.
    pub fn new(addr: Ipv4Addr, prefix_len: u8) -> Result<Self, ValidationError> {
        Ok(Self {
            addr,
            prefix_len: PrefixLen::new(prefix_len)?,
        })
    }

    /// Returns the IPv4 address.
    #[must_use]
    pub const fn addr(&self) -> Ipv4Addr {
        self.addr
    }

    /// Returns the validated prefix length.
    #[must_use]
    pub const fn prefix_len(&self) -> PrefixLen {
        self.prefix_len
    }
}

impl fmt::Display for Ipv4Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix_len)
    }
}

impl TryFrom<(Ipv4Addr, u8)> for Ipv4Prefix {
    type Error = ValidationError;

    fn try_from((addr, prefix_len): (Ipv4Addr, u8)) -> Result<Self, Self::Error> {
        Self::new(addr, prefix_len)
    }
}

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

fn decode_selector(
    kind: u8,
    bypass_mark: BypassMark,
    data: &[u8],
) -> Result<BypassSelector, ProtocolError> {
    match kind {
        SELECTOR_FWMARK => {
            if data.iter().any(|&byte| byte != 0) {
                return Err(ProtocolError::NonZeroReserved);
            }
            Ok(BypassSelector::Fwmark(bypass_mark))
        }
        SELECTOR_UID_RANGE => {
            if data[8..].iter().any(|&byte| byte != 0) {
                return Err(ProtocolError::NonZeroReserved);
            }
            let start = u32::from_le_bytes(data[0..4].try_into().expect("4 bytes"));
            let end = u32::from_le_bytes(data[4..8].try_into().expect("4 bytes"));
            Ok(BypassSelector::uid_range(start, end)?)
        }
        SELECTOR_CGROUP_V2 => {
            if data[4..].iter().any(|&byte| byte != 0) {
                return Err(ProtocolError::NonZeroReserved);
            }
            let plugin_pid = u32::from_le_bytes(data[0..4].try_into().expect("4 bytes"));
            Ok(BypassSelector::cgroup_v2(plugin_pid)?)
        }
        other => Err(ProtocolError::UnknownSelector(other)),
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

/// Reads a length-prefixed fixed-size frame, rejecting declared length mismatches
/// and premature EOF.
///
/// # Errors
/// Returns [`ProtocolError`] on I/O failure, length mismatch, or truncation.
pub fn read_frame<const N: usize>(reader: &mut impl Read) -> Result<[u8; N], ProtocolError> {
    let mut header = [0u8; FRAME_HEADER_LEN];
    read_exact_checked(reader, &mut header)?;
    let declared = u32::from_le_bytes(header) as usize;
    if declared != N {
        return Err(ProtocolError::WrongFrameLength {
            expected: N,
            actual: declared,
        });
    }
    let mut payload = [0u8; N];
    read_exact_checked(reader, &mut payload)?;
    Ok(payload)
}

/// Writes a length-prefixed fixed-size frame.
///
/// # Errors
/// Returns [`ProtocolError::Io`] if writing fails.
pub fn write_frame<const N: usize>(
    writer: &mut impl Write,
    payload: &[u8; N],
) -> Result<(), ProtocolError> {
    let declared = u32::try_from(N).map_err(|_| ProtocolError::WrongFrameLength {
        expected: N,
        actual: usize::MAX,
    })?;
    writer.write_all(&declared.to_le_bytes())?;
    writer.write_all(payload)?;
    Ok(())
}

fn read_exact_checked(reader: &mut impl Read, buf: &mut [u8]) -> Result<(), ProtocolError> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => {
                return Err(ProtocolError::Truncated {
                    expected: buf.len(),
                    actual: filled,
                });
            }
            Ok(n) => filled += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(ProtocolError::Io(err)),
        }
    }
    Ok(())
}

/// Rejects any unread bytes waiting on a connected UDS stream after a frame.
///
/// Uses a non-destructive `MSG_PEEK | MSG_DONTWAIT`; a closed peer is not an error.
///
/// # Errors
/// Returns [`ProtocolError::TrailingBytes`] if the peer sent extra bytes, or
/// [`ProtocolError::Io`] on an unexpected socket error.
#[cfg(target_os = "linux")]
pub fn ensure_no_trailing_bytes(stream: &UnixStream) -> Result<(), ProtocolError> {
    let mut byte = [0u8; 1];
    loop {
        // SAFETY: `stream` is a valid connected UDS file descriptor, `byte` is a
        // valid writable 1-byte buffer, and MSG_PEEK | MSG_DONTWAIT neither consumes
        // data nor blocks.
        let n = unsafe {
            libc::recv(
                stream.as_raw_fd(),
                byte.as_mut_ptr().cast::<libc::c_void>(),
                1,
                libc::MSG_PEEK | libc::MSG_DONTWAIT,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == io::ErrorKind::WouldBlock {
                return Ok(());
            }
            return Err(ProtocolError::Io(err));
        }
        return if n == 0 {
            Ok(())
        } else {
            Err(ProtocolError::TrailingBytes)
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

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
        let uid_request =
            request_with_selector(BypassSelector::uid_range(1, 2).expect("valid range"));
        let uid_base = uid_request.encode();
        for idx in 56..64 {
            let mut bytes = uid_base;
            bytes[idx] = 1;
            assert!(
                matches!(Request::decode(&bytes), Err(ProtocolError::NonZeroReserved)),
                "uidrange reserved byte at {idx} was accepted"
            );
        }

        let cgroup_request =
            request_with_selector(BypassSelector::cgroup_v2(42).expect("valid pid"));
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
            request_with_selector(BypassSelector::uid_range(1, 2).expect("valid uid range"))
                .encode();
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
}
