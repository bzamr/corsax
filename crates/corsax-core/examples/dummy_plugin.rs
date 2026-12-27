//! Tiny test-only dummy plugin implementing the Corsax plugin protocol.
//!
//! This example is built on demand by `tests/plugin_host.rs` and is not part of
//! the library or the released application. It accepts `--socket <path>`, speaks
//! newline-delimited JSON-RPC 2.0 over that Unix domain socket, and implements
//! `hello`, `start`, `stop`, `status`, and `log`.
//!
//! Optional test controls live in `dummy-behavior.json` in the plugin folder
//! (the Host runs plugins with the plugin folder as working directory):
//! - `hello_id`, `hello_version`, `hello_sdk_version`: override the `hello` result.
//! - `pid_file`: write the plugin process id to this relative path.
//! - `socket_path_file`: write the received `--socket` path to this relative path.
//! - `start_config_file`: write the `start` request `config` object to this
//!   relative path.
//! - `fail_start`: return a JSON-RPC error from `start` and report `error` state.
//! - `hang_on_stop`: ignore `stop` and Host disconnect, forcing the Host to kill it.
//! - `exit_before_connect`: exit immediately without connecting to the control socket.
//! - `connect_delay_ms`: delay before connecting, to exercise non-blocking startup.

#[cfg(unix)]
mod unix {
    use std::env;
    use std::fs;
    use std::io::{self, BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::os::unix::net::UnixStream;
    use std::path::PathBuf;
    use std::process::ExitCode;
    use std::thread;
    use std::time::Duration;

    use corsax_plugin_sdk::{
        HelloResult, LogLevel, LogParams, METHOD_HELLO, METHOD_LOG, METHOD_START, METHOD_STATUS,
        METHOD_STOP, PluginState, SDK_VERSION, StartParams, StartResult, StatusResult, StopResult,
    };
    use jsonrpc_lite::{JsonRpc, error::Error as RpcErrorObject};
    use serde_json::Value;

    const PLUGIN_ID: &str = "io.example.dummy";
    const PLUGIN_VERSION: &str = "0.1.0";
    const BEHAVIOR_FILE: &str = "dummy-behavior.json";
    const RPC_STATE_ERROR: i64 = -32000;

    type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

    pub fn main() -> ExitCode {
        match run() {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("dummy plugin error: {error}");
                ExitCode::FAILURE
            }
        }
    }

    fn run() -> Result<()> {
        let socket_path = parse_socket_path()?;
        let behavior = Behavior::load();
        if let Some(path) = &behavior.pid_file {
            fs::write(path, std::process::id().to_string())?;
        }
        if let Some(path) = &behavior.socket_path_file {
            fs::write(path, socket_path.to_string_lossy().as_bytes())?;
        }
        if behavior.exit_before_connect {
            return Err("simulated startup failure before connecting".into());
        }
        if behavior.connect_delay_ms > 0 {
            thread::sleep(Duration::from_millis(behavior.connect_delay_ms));
        }

        let stream = UnixStream::connect(&socket_path)?;
        let mut reader = BufReader::new(stream.try_clone()?);
        let mut writer = stream;

        println!("dummy plugin stdout ready");
        eprintln!("dummy plugin stderr diagnostics");
        send_log(
            &mut writer,
            LogLevel::Info,
            "dummy plugin connected to host",
        )?;

        let mut plugin = DummyPlugin::new(behavior);
        let mut line = String::new();
        loop {
            line.clear();
            let bytes = reader.read_line(&mut line)?;
            if bytes == 0 {
                if plugin.behavior.hang_on_stop {
                    // Simulate a plugin that violates the protocol and never exits.
                    loop {
                        thread::sleep(Duration::from_secs(60));
                    }
                }
                break;
            }
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                continue;
            }

            let message = match JsonRpc::parse(trimmed) {
                Ok(message) => message,
                Err(error) => {
                    let response = JsonRpc::error(
                        (),
                        RpcErrorObject {
                            code: -32700,
                            message: format!("parse error: {error}"),
                            data: None,
                        },
                    );
                    send_message(&mut writer, &response)?;
                    continue;
                }
            };
            if message.get_version() != Some("2.0") {
                let response = JsonRpc::error(
                    (),
                    RpcErrorObject {
                        code: -32600,
                        message: "invalid request: expected jsonrpc 2.0".to_owned(),
                        data: None,
                    },
                );
                send_message(&mut writer, &response)?;
                continue;
            }

            match message {
                JsonRpc::Request(request) => {
                    let method = request.method.clone();
                    let response = plugin.handle_request(&request, &mut writer)?;
                    if let Some(response) = response {
                        send_message(&mut writer, &response)?;
                    }
                    if method == METHOD_STOP && !plugin.behavior.hang_on_stop {
                        break;
                    }
                }
                JsonRpc::Notification(_) | JsonRpc::Success(_) | JsonRpc::Error(_) => {
                    // The Host only sends requests; ignore anything else.
                }
            }
        }
        writer.flush()?;
        Ok(())
    }

    struct DummyPlugin {
        behavior: Behavior,
        state: PluginState,
        socks_listener: Option<TcpListener>,
        status_message: Option<String>,
    }

    impl DummyPlugin {
        fn new(behavior: Behavior) -> Self {
            Self {
                behavior,
                state: PluginState::Stopped,
                socks_listener: None,
                status_message: None,
            }
        }

        fn handle_request(
            &mut self,
            request: &jsonrpc_lite::Request,
            writer: &mut UnixStream,
        ) -> Result<Option<JsonRpc>> {
            let id = request.id.clone();
            let params_value = request.params.clone().map_or(Value::Null, Value::from);

            let response = match request.method.as_str() {
                METHOD_HELLO => {
                    let result = HelloResult {
                        id: self.behavior.hello_id.clone(),
                        version: self.behavior.hello_version.clone(),
                        sdk_version: self.behavior.hello_sdk_version,
                        ..HelloResult::default()
                    };
                    JsonRpc::success(id, &serde_json::to_value(result)?)
                }
                METHOD_START => {
                    let params: StartParams = match serde_json::from_value(params_value) {
                        Ok(params) => params,
                        Err(_) => {
                            return Ok(Some(JsonRpc::error(id, RpcErrorObject::invalid_params())));
                        }
                    };
                    if let Some(path) = &self.behavior.start_config_file {
                        fs::write(path, serde_json::to_vec(&params.config)?)?;
                    }
                    if matches!(self.state, PluginState::Starting | PluginState::Running) {
                        return Ok(Some(rpc_error(
                            id,
                            RPC_STATE_ERROR,
                            "plugin is already running",
                        )));
                    }
                    if self.behavior.fail_start {
                        self.state = PluginState::Error;
                        self.status_message = Some("dummy start failure".to_owned());
                        return Ok(Some(rpc_error(id, RPC_STATE_ERROR, "dummy start failure")));
                    }
                    self.state = PluginState::Starting;
                    let listener = match TcpListener::bind("127.0.0.1:0") {
                        Ok(listener) => listener,
                        Err(error) => {
                            self.state = PluginState::Error;
                            self.status_message =
                                Some(format!("failed to bind loopback SOCKS5 listener: {error}"));
                            return Ok(Some(rpc_error(
                                id,
                                RPC_STATE_ERROR,
                                format!("failed to start tunnel: {error}"),
                            )));
                        }
                    };
                    let address = listener.local_addr()?;
                    self.socks_listener = Some(listener);
                    self.state = PluginState::Running;
                    self.status_message = None;
                    send_log(writer, LogLevel::Info, "dummy tunnel started")?;
                    let result = StartResult {
                        socks5_addr: address.to_string(),
                    };
                    JsonRpc::success(id, &serde_json::to_value(result)?)
                }
                METHOD_STOP => {
                    if self.behavior.hang_on_stop {
                        return Ok(None);
                    }
                    self.socks_listener.take();
                    self.state = PluginState::Stopped;
                    self.status_message = None;
                    let result = StopResult { ok: true };
                    JsonRpc::success(id, &serde_json::to_value(result)?)
                }
                METHOD_STATUS => {
                    let result = StatusResult {
                        state: self.state,
                        message: self.status_message.clone(),
                    };
                    JsonRpc::success(id, &serde_json::to_value(result)?)
                }
                _ => JsonRpc::error(id, RpcErrorObject::method_not_found()),
            };
            Ok(Some(response))
        }
    }

    struct Behavior {
        hello_id: String,
        hello_version: String,
        hello_sdk_version: u32,
        pid_file: Option<PathBuf>,
        socket_path_file: Option<PathBuf>,
        start_config_file: Option<PathBuf>,
        fail_start: bool,
        hang_on_stop: bool,
        exit_before_connect: bool,
        connect_delay_ms: u64,
    }

    impl Behavior {
        fn load() -> Self {
            let mut behavior = Self {
                hello_id: PLUGIN_ID.to_owned(),
                hello_version: PLUGIN_VERSION.to_owned(),
                hello_sdk_version: SDK_VERSION,
                pid_file: None,
                socket_path_file: None,
                start_config_file: None,
                fail_start: false,
                hang_on_stop: false,
                exit_before_connect: false,
                connect_delay_ms: 0,
            };
            let Ok(contents) = fs::read_to_string(BEHAVIOR_FILE) else {
                return behavior;
            };
            let Ok(value) = serde_json::from_str::<Value>(&contents) else {
                return behavior;
            };
            if let Some(id) = value.get("hello_id").and_then(Value::as_str) {
                behavior.hello_id = id.to_owned();
            }
            if let Some(version) = value.get("hello_version").and_then(Value::as_str) {
                behavior.hello_version = version.to_owned();
            }
            if let Some(version) = value.get("hello_sdk_version").and_then(Value::as_u64) {
                behavior.hello_sdk_version = u32::try_from(version).unwrap_or(u32::MAX);
            }
            if let Some(path) = value.get("pid_file").and_then(Value::as_str) {
                behavior.pid_file = Some(PathBuf::from(path));
            }
            if let Some(path) = value.get("socket_path_file").and_then(Value::as_str) {
                behavior.socket_path_file = Some(PathBuf::from(path));
            }
            if let Some(path) = value.get("start_config_file").and_then(Value::as_str) {
                behavior.start_config_file = Some(PathBuf::from(path));
            }
            if let Some(fail) = value.get("fail_start").and_then(Value::as_bool) {
                behavior.fail_start = fail;
            }
            if let Some(hang) = value.get("hang_on_stop").and_then(Value::as_bool) {
                behavior.hang_on_stop = hang;
            }
            if let Some(exit) = value.get("exit_before_connect").and_then(Value::as_bool) {
                behavior.exit_before_connect = exit;
            }
            if let Some(delay) = value.get("connect_delay_ms").and_then(Value::as_u64) {
                behavior.connect_delay_ms = delay;
            }
            behavior
        }
    }

    fn rpc_error(id: jsonrpc_lite::Id, code: i64, message: impl Into<String>) -> JsonRpc {
        JsonRpc::error(
            id,
            RpcErrorObject {
                code,
                message: message.into(),
                data: None,
            },
        )
    }

    fn send_message(writer: &mut UnixStream, message: &JsonRpc) -> Result<()> {
        let line = serde_json::to_string(message)?;
        writer.write_all(line.as_bytes())?;
        writer.write_all(b"\n")?;
        writer.flush()?;
        Ok(())
    }

    fn send_log(writer: &mut UnixStream, level: LogLevel, message: &str) -> Result<()> {
        let params = serde_json::to_value(LogParams {
            level,
            message: message.to_owned(),
        })?;
        let notification = JsonRpc::notification_with_params(METHOD_LOG, params);
        send_message(writer, &notification)
    }

    fn parse_socket_path() -> Result<PathBuf> {
        let mut args = env::args_os().skip(1);
        while let Some(arg) = args.next() {
            if arg.to_str() == Some("--socket") {
                let Some(path) = args.next() else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "--socket requires a path",
                    )
                    .into());
                };
                return Ok(PathBuf::from(path));
            }
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: dummy_plugin --socket <path>",
        )
        .into())
    }
}

#[cfg(unix)]
fn main() -> std::process::ExitCode {
    unix::main()
}

#[cfg(not(unix))]
fn main() -> std::process::ExitCode {
    eprintln!("dummy_plugin requires Unix domain sockets");
    std::process::ExitCode::FAILURE
}
