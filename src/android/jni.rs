//! JNI bridge to the main-APK Java glue (`io.github.bzamr.corsax.android.CorsaxAndroid`).
//!
//! Translation units run on Rust worker threads. On Android a native thread
//! only sees the system class loader with `FindClass`, so the app classes are
//! resolved through the application `Context`'s `ClassLoader` (cached in a
//! process-global reference). All JNI work goes through `nsh::with_env`, which
//! attaches the thread and clears pending Java exceptions after each call.

#![cfg(target_os = "android")]

use std::future::Future;
use std::os::fd::{FromRawFd, OwnedFd};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::OnceLock;
use std::time::Duration;

use nsh::activity;
use nsh::jni;
use nsh::jni::JNIEnv;
use nsh::jni::objects::{GlobalRef, JClass, JObject, JObjectArray, JString, JValue};
use nsh::jni::sys::jobject;

/// Binary name of the main-APK Java glue class, as expected by
/// `ClassLoader.loadClass`.
const CORE_CLASS_NAME: &str = "io.github.bzamr.corsax.android.CorsaxAndroid";
/// Framework class that owns the static `prepare(Context)` consent method.
const VPN_SERVICE_CLASS_NAME: &str = "android.net.VpnService";
/// Bound on the user-facing VPN consent prompt before the worker gives up.
const VPN_CONSENT_TIMEOUT: Duration = Duration::from_secs(120);

static CORE_CLASS: OnceLock<GlobalRef> = OnceLock::new();

/// A Java receive returned the disconnect sentinel `""`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReceiveSentinel {
    Timeout,
    Disconnected,
}

/// Result of one `receivePluginMessage` call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ReceivedPluginMessage {
    Message(String),
    Sentinel(ReceiveSentinel),
}

enum BridgeError {
    Jni(jni::errors::Error),
    Message(String),
}

impl From<jni::errors::Error> for BridgeError {
    fn from(error: jni::errors::Error) -> Self {
        Self::Jni(error)
    }
}

impl From<String> for BridgeError {
    fn from(message: String) -> Self {
        Self::Message(message)
    }
}

type BridgeResult<T> = Result<T, BridgeError>;

type ActivityAnswer = Result<activity::ActivityResult, activity::ActivityError>;
type StartedActivity = Pin<Box<dyn Future<Output = ActivityAnswer> + Send + 'static>>;

fn with_bridge<R>(f: impl FnOnce(&mut JNIEnv<'_>) -> BridgeResult<R>) -> Result<R, String> {
    match nsh::with_env(|env| match f(env) {
        Ok(value) => Ok(Ok(value)),
        Err(BridgeError::Message(message)) => Ok(Err(message)),
        Err(BridgeError::Jni(error)) => Err(error),
    }) {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(message)) => Err(message),
        Err(error) => Err(format!("JNI call failed: {error}")),
    }
}

fn app_context<'local>() -> BridgeResult<JObject<'local>> {
    let context = ndk_context::android_context().context();
    if context.is_null() {
        return Err("Android application context is unavailable"
            .to_owned()
            .into());
    }
    // SAFETY: ndk-context exposes the application Context jobject for the
    // process lifetime; the wrapper does not own or delete the reference.
    Ok(unsafe { JObject::from_raw(context as jobject) })
}

fn app_class_loader<'local>(
    env: &mut JNIEnv<'local>,
    context: &JObject<'_>,
) -> BridgeResult<JObject<'local>> {
    let loader = env
        .call_method(context, "getClassLoader", "()Ljava/lang/ClassLoader;", &[])?
        .l()?;
    if loader.is_null() {
        return Err("application Context ClassLoader is unavailable"
            .to_owned()
            .into());
    }
    Ok(loader)
}

fn load_class<'local>(
    env: &mut JNIEnv<'local>,
    loader: &JObject<'_>,
    dotted_name: &str,
) -> BridgeResult<JClass<'local>> {
    let name = env.new_string(dotted_name)?;
    let class = env
        .call_method(
            loader,
            "loadClass",
            "(Ljava/lang/String;)Ljava/lang/Class;",
            &[JValue::Object(&name)],
        )?
        .l()?;
    if class.is_null() {
        return Err(format!("Java class {dotted_name} was not found").into());
    }
    Ok(JClass::from(class))
}

fn corsax_class<'local>(
    env: &mut JNIEnv<'local>,
    context: &JObject<'_>,
) -> BridgeResult<&'static GlobalRef> {
    if let Some(class) = CORE_CLASS.get() {
        return Ok(class);
    }
    let loader = app_class_loader(env, context)?;
    let class = load_class(env, &loader, CORE_CLASS_NAME)?;
    let global = env.new_global_ref(&class)?;
    let _ = CORE_CLASS.set(global);
    Ok(CORE_CLASS
        .get()
        .expect("CorsaxAndroid class reference was cached"))
}

fn with_core<R>(
    f: impl for<'local> FnOnce(
        &mut JNIEnv<'local>,
        &JClass<'local>,
        &JObject<'local>,
    ) -> BridgeResult<R>,
) -> Result<R, String> {
    with_bridge(|env| {
        let context = app_context()?;
        let class_ref = corsax_class(env, &context)?;
        let class: &JClass<'_> = class_ref.as_obj().into();
        f(env, class, &context)
    })
}

fn take_java_string(env: &mut JNIEnv<'_>, object: &JObject<'_>) -> BridgeResult<Option<String>> {
    if object.is_null() {
        return Ok(None);
    }
    let string_ref: &JString<'_> = object.into();
    Ok(Some(String::from(env.get_string(string_ref)?)))
}

fn last_error(env: &mut JNIEnv<'_>, class: &JClass<'_>) -> BridgeResult<Option<String>> {
    let value = env
        .call_static_method(class, "lastError", "()Ljava/lang/String;", &[])?
        .l()?;
    take_java_string(env, &value)
}

fn java_failure(env: &mut JNIEnv<'_>, class: &JClass<'_>, fallback: &str) -> BridgeError {
    match last_error(env, class) {
        Ok(Some(message)) if !message.is_empty() => BridgeError::Message(message),
        _ => BridgeError::Message(fallback.to_owned()),
    }
}

fn check_error_string(result: Option<String>, fallback: &str) -> BridgeResult<()> {
    match result {
        None => Ok(()),
        Some(message) if message.is_empty() => Err(fallback.to_owned().into()),
        Some(message) => Err(message.into()),
    }
}

/// Returns `<app_files>` from `CorsaxAndroid.filesDir(Context)`.
pub(crate) fn files_dir() -> Result<PathBuf, String> {
    with_core(|env, class, context| {
        let value = env
            .call_static_method(
                class,
                "filesDir",
                "(Landroid/content/Context;)Ljava/lang/String;",
                &[JValue::Object(context)],
            )?
            .l()?;
        let Some(dir) = take_java_string(env, &value)? else {
            return Err(java_failure(env, class, "CorsaxAndroid.filesDir failed"));
        };
        if dir.is_empty() {
            return Err("CorsaxAndroid.filesDir returned an empty path"
                .to_owned()
                .into());
        }
        Ok(PathBuf::from(dir))
    })
}

/// Returns `"package|serviceClass"` entries discovered by Android's
/// `PackageManager.queryIntentServices`.
pub(crate) fn query_plugin_services() -> Result<Vec<String>, String> {
    with_core(|env, class, context| -> BridgeResult<Vec<String>> {
        let value = env
            .call_static_method(
                class,
                "queryPluginServices",
                "(Landroid/content/Context;)[Ljava/lang/String;",
                &[JValue::Object(context)],
            )?
            .l()?;
        if value.is_null() {
            return Err(java_failure(
                env,
                class,
                "CorsaxAndroid.queryPluginServices failed",
            ));
        }
        let array = JObjectArray::from(value);
        let length = env.get_array_length(&array)?;
        let mut entries = Vec::with_capacity(length.max(0) as usize);
        for index in 0..length {
            let element = env.get_object_array_element(&array, index)?;
            if let Some(entry) = take_java_string(env, &element)? {
                entries.push(entry);
            }
        }
        Ok(entries)
    })
}

/// Binds a plugin APK service with an explicit component and timeout.
pub(crate) fn bind_plugin(
    package_name: &str,
    service_class: &str,
    timeout_ms: i64,
) -> Result<(), String> {
    with_core(|env, class, context| {
        let package = env.new_string(package_name)?;
        let service = env.new_string(service_class)?;
        let result = env
            .call_static_method(
                class,
                "bindPlugin",
                "(Landroid/content/Context;Ljava/lang/String;Ljava/lang/String;J)Ljava/lang/String;",
                &[
                    JValue::Object(context),
                    JValue::Object(&package),
                    JValue::Object(&service),
                    JValue::Long(timeout_ms),
                ],
            )?
            .l()?;
        let message = take_java_string(env, &result)?;
        check_error_string(message, "CorsaxAndroid.bindPlugin failed")
    })
}

/// Sends one JSON-RPC envelope string to the bound plugin service.
pub(crate) fn send_plugin_message(message: &str) -> Result<(), String> {
    with_core(|env, class, _context| {
        let json = env.new_string(message)?;
        let result = env
            .call_static_method(
                class,
                "sendPluginMessage",
                "(Ljava/lang/String;)Ljava/lang/String;",
                &[JValue::Object(&json)],
            )?
            .l()?;
        let error = take_java_string(env, &result)?;
        check_error_string(error, "CorsaxAndroid.sendPluginMessage failed")
    })
}

/// Receives the next JSON-RPC envelope string or a timeout/disconnect sentinel.
pub(crate) fn receive_plugin_message(timeout_ms: i64) -> Result<ReceivedPluginMessage, String> {
    if timeout_ms < 0 {
        return Err("receivePluginMessage timeout must not be negative".to_owned());
    }
    with_core(|env, class, _context| {
        let value = env
            .call_static_method(
                class,
                "receivePluginMessage",
                "(J)Ljava/lang/String;",
                &[JValue::Long(timeout_ms)],
            )?
            .l()?;
        if value.is_null() {
            return match last_error(env, class)? {
                Some(message) if !message.is_empty() => Err(message.into()),
                _ => Ok(ReceivedPluginMessage::Sentinel(ReceiveSentinel::Timeout)),
            };
        }
        let message = take_java_string(env, &value)?.unwrap_or_default();
        if message.is_empty() {
            Ok(ReceivedPluginMessage::Sentinel(
                ReceiveSentinel::Disconnected,
            ))
        } else {
            Ok(ReceivedPluginMessage::Message(message))
        }
    })
}

/// Idempotently unbinds the Java plugin service and stops its HandlerThread.
pub(crate) fn unbind_plugin() -> Result<(), String> {
    with_core(|env, class, _context| {
        let result = env
            .call_static_method(class, "unbindPlugin", "()Ljava/lang/String;", &[])?
            .l()?;
        let error = take_java_string(env, &result)?;
        check_error_string(error, "CorsaxAndroid.unbindPlugin failed")
    })
}

/// Establishes the Android `VpnService` TUN and takes ownership of its raw fd.
///
/// The returned [`OwnedFd`] owns the detached descriptor; Java does not close
/// it after transferring it to Rust.
pub(crate) fn establish_vpn(active_plugin_package: &str) -> Result<OwnedFd, String> {
    with_core(|env, class, context| -> BridgeResult<OwnedFd> {
        let package = env.new_string(active_plugin_package)?;
        let fd = env
            .call_static_method(
                class,
                "establishVpn",
                "(Landroid/content/Context;Ljava/lang/String;)I",
                &[JValue::Object(context), JValue::Object(&package)],
            )?
            .i()?;
        if fd < 0 {
            return Err(java_failure(
                env,
                class,
                "CorsaxAndroid.establishVpn failed",
            ));
        }
        // SAFETY: `establishVpn` returned a detached fd >= 0 and transferred
        // ownership to the caller.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    })
}

/// Stops `CorsaxVpnService` idempotently.
pub(crate) fn stop_vpn() -> Result<(), String> {
    with_core(|env, class, context| {
        let result = env
            .call_static_method(
                class,
                "stopVpn",
                "(Landroid/content/Context;)Ljava/lang/String;",
                &[JValue::Object(context)],
            )?
            .l()?;
        let error = take_java_string(env, &result)?;
        check_error_string(error, "CorsaxAndroid.stopVpn failed")
    })
}

/// Requests `VpnService.prepare(Context)` consent and waits for `RESULT_OK`.
pub(crate) fn request_vpn_permission() -> Result<(), String> {
    let pending: Option<StartedActivity> =
        with_bridge(|env| -> BridgeResult<Option<StartedActivity>> {
            let context = app_context()?;
            let loader = app_class_loader(env, &context)?;
            let vpn_service = load_class(env, &loader, VPN_SERVICE_CLASS_NAME)?;
            let intent = env
                .call_static_method(
                    &vpn_service,
                    "prepare",
                    "(Landroid/content/Context;)Landroid/content/Intent;",
                    &[JValue::Object(&context)],
                )?
                .l()?;
            if intent.is_null() {
                return Ok(None);
            }
            let started = activity::start_for_result(env, &intent);
            Ok(Some(Box::pin(started) as StartedActivity))
        })?;

    let Some(started) = pending else {
        return Ok(());
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .map_err(|error| format!("failed to build VPN consent runtime: {error}"))?;
    let answer = runtime.block_on(async {
        match tokio::time::timeout(VPN_CONSENT_TIMEOUT, started).await {
            Ok(result) => result,
            Err(_) => Err(activity::ActivityError::Failed(
                "timed out waiting for VPN permission".to_owned(),
            )),
        }
    });
    match answer {
        Ok(result) if result.code == activity::RESULT_OK => Ok(()),
        Ok(result) => Err(format!(
            "VPN permission was not granted (result code {})",
            result.code
        )),
        Err(error) => Err(format!("failed to request VPN permission: {error}")),
    }
}
