use super::*;
use std::sync::Mutex;

/// Test-only mock proving the seam is object-safe and usable without root.
#[derive(Default)]
struct MockSystem {
    calls: Mutex<Vec<&'static str>>,
}

impl SystemOps for MockSystem {
    fn create_tun(&self, _request: &Request) -> Result<OwnedFd, SystemError> {
        self.calls.lock().expect("lock poisoned").push("create_tun");
        let null = std::fs::File::open("/dev/null").expect("open /dev/null");
        Ok(null.into())
    }

    fn apply_policy(&self, _request: &Request, _tun_fd: &OwnedFd) -> Result<(), SystemError> {
        self.calls
            .lock()
            .expect("lock poisoned")
            .push("apply_policy");
        Ok(())
    }

    fn cleanup(&self, _state: &StateRecord, _mode: CleanupMode) -> Result<(), SystemError> {
        self.calls.lock().expect("lock poisoned").push("cleanup");
        Ok(())
    }
}

#[test]
fn seam_is_object_safe_and_callable() {
    use crate::protocol::{
        BypassMark, BypassSelector, IfName, Ipv4Prefix, Priorities, Priority, RequestCommand,
        TableId,
    };
    use crate::state::TeardownPolicy;
    use std::net::Ipv4Addr;

    let system: &dyn SystemOps = &MockSystem::default();
    let mark = BypassMark::new(1).expect("valid mark");
    let request = Request {
        command: RequestCommand::CreateTun,
        table_id: TableId::new(520).expect("valid table"),
        bypass_mark: mark,
        ifname: IfName::new("corsax0").expect("valid ifname"),
        priorities: Priorities::from_base(Priority::new(1000).expect("valid priority"))
            .expect("valid tiers"),
        tun_prefix: Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 1), 24).expect("valid prefix"),
        bypass: BypassSelector::Fwmark(mark),
    };
    let state = StateRecord {
        ifname: request.ifname.clone(),
        table_id: request.table_id,
        priorities: request.priorities,
        fwmark: request.bypass_mark,
        bypass: Some(request.bypass),
        pid: 1,
        teardown_policy: TeardownPolicy::CleanAll,
    };
    let fd = system.create_tun(&request).expect("mock create_tun");
    system
        .apply_policy(&request, &fd)
        .expect("mock apply_policy");
    system
        .cleanup(&state, CleanupMode::Full)
        .expect("mock cleanup");
}

#[test]
fn system_error_preserves_io_source() {
    use std::error::Error as _;

    let err = SystemError::Netlink(io::Error::from_raw_os_error(libc::EEXIST));
    let source = err
        .source()
        .and_then(|source| source.downcast_ref::<io::Error>());
    assert_eq!(source.and_then(io::Error::raw_os_error), Some(libc::EEXIST));

    let err = SystemError::Cgroup(io::Error::from(io::ErrorKind::Unsupported));
    let source = err
        .source()
        .and_then(|source| source.downcast_ref::<io::Error>());
    assert_eq!(
        source.map(io::Error::kind),
        Some(io::ErrorKind::Unsupported)
    );
}

#[test]
fn tun_rs_without_default_features_exposes_builder_api() {
    // Verify the declared tun-rs version/features expose the builder API
    // used to create the device without spawning CLI tools.
    let builder = tun_rs::DeviceBuilder::default().name("corsax0");
    let _: &tun_rs::DeviceBuilder = &builder;
}
