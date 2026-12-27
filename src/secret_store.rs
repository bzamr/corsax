//! Host-owned secret storage scoped by plugin and field key.
//!
//! Secrets are kept out of JSON files, logs, and SQLite. Callers use the
//! [`SecretStore`] trait so tests can substitute [`MemorySecretStore`] without
//! touching the user's real OS keyring. On Linux the production implementation
//! is [`KeyringSecretStore`], backed by the Secret Service.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Mutex;

use corsax_core::is_safe_plugin_id;

#[cfg(target_os = "linux")]
const KEYRING_SERVICE: &str = "corsax";
#[cfg(target_os = "linux")]
const KEYRING_INDEX_SERVICE: &str = "corsax.keys";

/// Storage for plugin secrets, keyed strictly by `(plugin_id, field_key)`.
///
/// Implementations must never include secret values in returned errors or
/// debug output. Missing entries are represented by `Ok(None)` from
/// [`SecretStore::get`] and by a successful no-op for [`SecretStore::delete`].
pub trait SecretStore: Send + Sync {
    /// Reads the secret for `plugin_id` and `field_key`, or `None` when absent.
    ///
    /// # Errors
    ///
    /// Returns a message without the secret value when the plugin id or field
    /// key is invalid or the backing store cannot be read.
    fn get(&self, plugin_id: &str, field_key: &str) -> Result<Option<String>, String>;

    /// Stores or overwrites the secret for `plugin_id` and `field_key`.
    ///
    /// # Errors
    ///
    /// Returns a message without the secret value when the plugin id or field
    /// key is invalid or the backing store cannot be written.
    fn set(&self, plugin_id: &str, field_key: &str, value: &str) -> Result<(), String>;

    /// Removes one secret, succeeding when it is already absent.
    ///
    /// # Errors
    ///
    /// Returns a message when the plugin id or field key is invalid or the
    /// backing store cannot be updated.
    fn delete(&self, plugin_id: &str, field_key: &str) -> Result<(), String>;

    /// Removes every secret tracked for `plugin_id`.
    ///
    /// Used when removing a plugin with `delete_data = true`. Secrets belonging
    /// to other plugins are left untouched.
    ///
    /// # Errors
    ///
    /// Returns a message when the plugin id is invalid or any tracked entry
    /// cannot be removed.
    fn delete_plugin(&self, plugin_id: &str) -> Result<(), String>;

    /// Loads the present secrets for `plugin_id` from `keys` into a map.
    ///
    /// Keys with no stored value are omitted. The returned map is for in-memory
    /// IPC use only and must not be serialized to disk or logged.
    ///
    /// # Errors
    ///
    /// Returns the same validation or backing-store errors as [`SecretStore::get`].
    fn load_secrets(
        &self,
        plugin_id: &str,
        keys: &[&str],
    ) -> Result<BTreeMap<String, String>, String> {
        validate_plugin_id(plugin_id)?;
        let mut secrets = BTreeMap::new();
        for key in keys {
            if let Some(value) = self.get(plugin_id, key)? {
                secrets.insert((*key).to_owned(), value);
            }
        }
        Ok(secrets)
    }
}

/// In-memory [`SecretStore`] for tests and mock host environments.
///
/// Debug output reports only the number of stored entries so values cannot
/// leak through logging.
#[derive(Default)]
pub struct MemorySecretStore {
    entries: Mutex<BTreeMap<(String, String), String>>,
}

impl MemorySecretStore {
    /// Creates an empty in-memory secret store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl fmt::Debug for MemorySecretStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self
            .entries
            .lock()
            .expect("memory secret store lock poisoned")
            .len();
        formatter
            .debug_struct("MemorySecretStore")
            .field("entries", &count)
            .finish()
    }
}

impl SecretStore for MemorySecretStore {
    fn get(&self, plugin_id: &str, field_key: &str) -> Result<Option<String>, String> {
        validate_scope(plugin_id, field_key)?;
        let entries = self
            .entries
            .lock()
            .expect("memory secret store lock poisoned");
        Ok(entries
            .get(&(plugin_id.to_owned(), field_key.to_owned()))
            .cloned())
    }

    fn set(&self, plugin_id: &str, field_key: &str, value: &str) -> Result<(), String> {
        validate_scope(plugin_id, field_key)?;
        let mut entries = self
            .entries
            .lock()
            .expect("memory secret store lock poisoned");
        entries.insert(
            (plugin_id.to_owned(), field_key.to_owned()),
            value.to_owned(),
        );
        Ok(())
    }

    fn delete(&self, plugin_id: &str, field_key: &str) -> Result<(), String> {
        validate_scope(plugin_id, field_key)?;
        let mut entries = self
            .entries
            .lock()
            .expect("memory secret store lock poisoned");
        entries.remove(&(plugin_id.to_owned(), field_key.to_owned()));
        Ok(())
    }

    fn delete_plugin(&self, plugin_id: &str) -> Result<(), String> {
        validate_plugin_id(plugin_id)?;
        let mut entries = self
            .entries
            .lock()
            .expect("memory secret store lock poisoned");
        entries.retain(|(stored_plugin, _), _| stored_plugin != plugin_id);
        Ok(())
    }
}

/// Linux [`SecretStore`] backed by the OS Secret Service through `keyring`.
///
/// Secrets live under the `corsax` service with `<plugin_id>/<field_key>` as
/// the credential name. A small index credential under `corsax.keys` tracks
/// each plugin's field keys so [`SecretStore::delete_plugin`] can remove every
/// entry without enumerating the keyring. The index contains field names only,
/// never secret values.
#[cfg(target_os = "linux")]
#[derive(Debug, Default, Clone, Copy)]
pub struct KeyringSecretStore;

#[cfg(target_os = "linux")]
impl KeyringSecretStore {
    /// Creates a handle to the OS secret-service-backed store.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    fn index_entry(&self, plugin_id: &str) -> Result<keyring::Entry, String> {
        keyring::Entry::new(KEYRING_INDEX_SERVICE, plugin_id)
            .map_err(|error| format!("failed to open secret index for plugin {plugin_id}: {error}"))
    }

    fn secret_entry(&self, plugin_id: &str, field_key: &str) -> Result<keyring::Entry, String> {
        let account = secret_account(plugin_id, field_key);
        keyring::Entry::new(KEYRING_SERVICE, &account).map_err(|error| {
            format!("failed to open secret for plugin {plugin_id} field {field_key}: {error}")
        })
    }

    fn load_index(&self, plugin_id: &str) -> Result<Vec<String>, String> {
        let entry = self.index_entry(plugin_id)?;
        match entry.get_password() {
            Ok(encoded) => serde_json::from_str(&encoded).map_err(|error| {
                format!("failed to parse secret index for plugin {plugin_id}: {error}")
            }),
            Err(keyring::Error::NoEntry) => Ok(Vec::new()),
            Err(error) => Err(format!(
                "failed to read secret index for plugin {plugin_id}: {error}"
            )),
        }
    }

    fn save_index(&self, plugin_id: &str, keys: &[String]) -> Result<(), String> {
        let entry = self.index_entry(plugin_id)?;
        if keys.is_empty() {
            return match entry.delete_credential() {
                Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
                Err(error) => Err(format!(
                    "failed to remove secret index for plugin {plugin_id}: {error}"
                )),
            };
        }
        let encoded = serde_json::to_string(keys)
            .map_err(|error| format!("failed to serialize secret index: {error}"))?;
        entry.set_password(&encoded).map_err(|error| {
            format!("failed to write secret index for plugin {plugin_id}: {error}")
        })
    }

    fn delete_secret_entry(&self, plugin_id: &str, field_key: &str) -> Result<(), String> {
        let entry = self.secret_entry(plugin_id, field_key)?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(error) => Err(format!(
                "failed to delete secret for plugin {plugin_id} field {field_key}: {error}"
            )),
        }
    }
}

#[cfg(target_os = "linux")]
impl SecretStore for KeyringSecretStore {
    fn get(&self, plugin_id: &str, field_key: &str) -> Result<Option<String>, String> {
        validate_scope(plugin_id, field_key)?;
        let entry = self.secret_entry(plugin_id, field_key)?;
        match entry.get_password() {
            Ok(value) => Ok(Some(value)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(error) => Err(format!(
                "failed to read secret for plugin {plugin_id} field {field_key}: {error}"
            )),
        }
    }

    fn set(&self, plugin_id: &str, field_key: &str, value: &str) -> Result<(), String> {
        validate_scope(plugin_id, field_key)?;
        let mut keys = self.load_index(plugin_id)?;
        if !keys.iter().any(|key| key == field_key) {
            keys.push(field_key.to_owned());
            keys.sort();
            // Record the key before writing the secret so a failed index write
            // cannot leave an untracked secret behind.
            self.save_index(plugin_id, &keys)?;
        }
        let entry = self.secret_entry(plugin_id, field_key)?;
        entry.set_password(value).map_err(|error| {
            format!("failed to write secret for plugin {plugin_id} field {field_key}: {error}")
        })
    }

    fn delete(&self, plugin_id: &str, field_key: &str) -> Result<(), String> {
        validate_scope(plugin_id, field_key)?;
        self.delete_secret_entry(plugin_id, field_key)?;
        let mut keys = self.load_index(plugin_id)?;
        let previous_len = keys.len();
        keys.retain(|key| key != field_key);
        if keys.len() != previous_len {
            self.save_index(plugin_id, &keys)?;
        }
        Ok(())
    }

    fn delete_plugin(&self, plugin_id: &str) -> Result<(), String> {
        validate_plugin_id(plugin_id)?;
        let keys = self.load_index(plugin_id)?;
        for field_key in keys {
            validate_field_key(&field_key)?;
            self.delete_secret_entry(plugin_id, &field_key)?;
        }
        self.save_index(plugin_id, &[])?;
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn secret_account(plugin_id: &str, field_key: &str) -> String {
    format!("{plugin_id}/{field_key}")
}

fn validate_scope(plugin_id: &str, field_key: &str) -> Result<(), String> {
    validate_plugin_id(plugin_id)?;
    validate_field_key(field_key)
}

fn validate_plugin_id(plugin_id: &str) -> Result<(), String> {
    if !is_safe_plugin_id(plugin_id) {
        return Err("plugin id is not a safe plugin folder name".to_owned());
    }
    Ok(())
}

fn validate_field_key(field_key: &str) -> Result<(), String> {
    if field_key.is_empty() {
        return Err("secret field key must not be empty".to_owned());
    }
    if field_key.chars().any(char::is_control) {
        return Err("secret field key must not contain control characters".to_owned());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_store_sets_gets_overwrites_and_deletes() {
        let store = MemorySecretStore::new();
        assert_eq!(
            store.get("io.example.one", "token").expect("missing get"),
            None
        );

        store
            .set("io.example.one", "token", "first")
            .expect("set first");
        assert_eq!(
            store.get("io.example.one", "token").expect("get first"),
            Some("first".to_owned())
        );

        store
            .set("io.example.one", "token", "second")
            .expect("overwrite");
        assert_eq!(
            store.get("io.example.one", "token").expect("get second"),
            Some("second".to_owned())
        );

        store.delete("io.example.one", "token").expect("delete");
        assert_eq!(
            store.get("io.example.one", "token").expect("get deleted"),
            None
        );
        store
            .delete("io.example.one", "token")
            .expect("delete missing is a no-op");
    }

    #[test]
    fn memory_store_isolates_plugins_and_fields() {
        let store = MemorySecretStore::new();
        store
            .set("io.example.one", "token", "one-token")
            .expect("set plugin one");
        store
            .set("io.example.two", "token", "two-token")
            .expect("set plugin two");
        store
            .set("io.example.one", "password", "one-password")
            .expect("set second field");

        store
            .delete_plugin("io.example.one")
            .expect("delete plugin one");

        assert_eq!(
            store
                .get("io.example.one", "token")
                .expect("get plugin one"),
            None
        );
        assert_eq!(
            store
                .get("io.example.one", "password")
                .expect("get plugin one password"),
            None
        );
        assert_eq!(
            store
                .get("io.example.two", "token")
                .expect("get plugin two"),
            Some("two-token".to_owned())
        );
    }

    #[test]
    fn load_secrets_returns_only_present_keys() {
        let store = MemorySecretStore::new();
        store
            .set("io.example.one", "token", "secret-value")
            .expect("set token");

        let secrets = store
            .load_secrets("io.example.one", &["token", "missing", "other"])
            .expect("load secrets");
        assert_eq!(
            secrets,
            BTreeMap::from([("token".to_owned(), "secret-value".to_owned())])
        );

        let none = store
            .load_secrets("io.example.one", &["absent"])
            .expect("load absent key");
        assert!(none.is_empty());

        let empty = store
            .load_secrets("io.example.one", &[])
            .expect("load no keys");
        assert!(empty.is_empty());
    }

    #[test]
    fn debug_output_and_errors_do_not_leak_secret_values() {
        let store = MemorySecretStore::new();
        let secret = "hunter2-secret-value";
        store
            .set("io.example.one", "token", secret)
            .expect("set token");
        let debug = format!("{store:?}");
        assert!(!debug.contains(secret), "debug leaked secret: {debug}");
        assert!(debug.contains("entries: 1"), "{debug}");

        let error = store
            .set("bad:id", "token", secret)
            .expect_err("unsafe plugin id");
        assert!(!error.contains(secret), "error leaked secret: {error}");
    }

    #[test]
    fn unsafe_ids_and_empty_keys_are_rejected() {
        let store = MemorySecretStore::new();
        for plugin_id in ["../escape", "bad:id", "", "nested/id"] {
            assert!(
                store.get(plugin_id, "token").is_err(),
                "unsafe plugin id was accepted: {plugin_id:?}"
            );
        }
        assert!(store.get("io.example.one", "").is_err());
        assert!(store.set("io.example.one", "", "value").is_err());
        assert!(store.delete("io.example.one", "").is_err());
    }
}
