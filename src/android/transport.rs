//! JNI-backed [`RpcTransport`] for the bound Android plugin service.

#![cfg(target_os = "android")]

use std::time::Duration;

use crate::plugin_rpc::{RpcTransport, TransportReceive};

use super::jni;

/// Sends and receives JSON-RPC envelopes through the main-APK Java glue.
pub(crate) struct AndroidTransport;

impl RpcTransport for AndroidTransport {
    fn send(&mut self, message: &str) -> Result<(), String> {
        jni::send_plugin_message(message)
    }

    fn receive(&mut self, timeout: Duration) -> Result<TransportReceive, String> {
        // Java `receivePluginMessage(0)` polls without blocking; a non-zero
        // duration is rounded up to at least 1 ms so we do not busy-spin.
        let timeout_ms = if timeout.is_zero() {
            0
        } else {
            timeout.as_millis().clamp(1, i64::MAX as u128) as i64
        };
        match jni::receive_plugin_message(timeout_ms)? {
            jni::ReceivedPluginMessage::Message(message) => Ok(TransportReceive::Message(message)),
            jni::ReceivedPluginMessage::Sentinel(jni::ReceiveSentinel::Timeout) => {
                Ok(TransportReceive::Timeout)
            }
            jni::ReceivedPluginMessage::Sentinel(jni::ReceiveSentinel::Disconnected) => {
                Ok(TransportReceive::Disconnected)
            }
        }
    }
}
