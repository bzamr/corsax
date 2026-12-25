#![cfg(unix)]

mod common;

// Include the private worker module in this test crate so its shutdown API can
// be exercised without making application-internal types public.
#[path = "../src/connection.rs"]
mod connection;

use std::path::PathBuf;
use std::process::Command as ProcessCommand;
use std::thread;
use std::time::{Duration, Instant};

use common::{PluginFixture, read_trimmed};
use connection::{Command, ConnectionStatus, WorkerEvent, WorkerHandle};
use serde_json::json;

fn wait_for_event(
    worker: &WorkerHandle,
    predicate: impl Fn(&WorkerEvent) -> bool,
    timeout: Duration,
) -> WorkerEvent {
    let deadline = Instant::now() + timeout;
    loop {
        for event in worker.drain_events() {
            if predicate(&event) {
                return event;
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for worker event"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

fn wait_for_status(worker: &WorkerHandle, expected: ConnectionStatus) {
    let event = wait_for_event(
        worker,
        |event| {
            matches!(
                event,
                WorkerEvent::Status { status, .. } if *status == expected
            )
        },
        Duration::from_secs(15),
    );
    if let WorkerEvent::Status { status, .. } = event {
        assert_eq!(status.label(), expected.label());
    }
}

fn process_exists(pid: u32) -> bool {
    ProcessCommand::new("kill")
        .args(["-0", &pid.to_string()])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

#[test]
fn quit_stops_plugin_and_removes_socket() {
    let fixture = PluginFixture::dummy(json!({
        "pid_file": "dummy.pid",
        "socket_path_file": "socket.path",
    }));
    let mut worker = WorkerHandle::spawn(Some(fixture.path().to_path_buf()));
    worker.send(Command::Connect).expect("send connect");
    wait_for_status(&worker, ConnectionStatus::Connected);
    worker.send(Command::Disconnect).expect("send disconnect");
    wait_for_status(&worker, ConnectionStatus::Disconnected);
    worker.send(Command::Connect).expect("send reconnect");
    wait_for_status(&worker, ConnectionStatus::Connected);

    let socket_path = PathBuf::from(read_trimmed(&fixture.path().join("socket.path")));
    let pid: u32 = read_trimmed(&fixture.path().join("dummy.pid"))
        .parse()
        .expect("pid file contains a number");
    assert!(socket_path.exists(), "socket should exist while connected");
    assert!(process_exists(pid), "plugin should be running");

    worker.send(Command::Quit).expect("send quit");
    wait_for_event(
        &worker,
        |event| matches!(event, WorkerEvent::QuitComplete),
        Duration::from_secs(8),
    );
    worker.join();

    assert!(!socket_path.exists(), "quit must remove the UDS socket");
    assert!(!process_exists(pid), "quit must reap the plugin process");
}
