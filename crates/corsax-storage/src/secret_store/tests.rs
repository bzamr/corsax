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
