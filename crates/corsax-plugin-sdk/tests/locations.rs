use corsax_plugin_sdk::{
    HelloResult, ListLocationsParams, ListLocationsResult, Location, StartParams,
};
use serde_json::{Map, Value, json};

#[test]
fn legacy_location_fields_are_optional_and_backwards_compatible() {
    let hello: HelloResult = serde_json::from_value(json!({
        "id": "io.example.vpn",
        "version": "1.0.0",
        "sdk_version": 1
    }))
    .expect("legacy hello");
    assert!(!hello.has_locations);
    assert!(
        !serde_json::to_value(hello)
            .expect("serialize hello")
            .as_object()
            .is_some_and(|object| object.contains_key("has_locations"))
    );

    let start: StartParams =
        serde_json::from_value(json!({"config": {"region": "eu"}})).expect("legacy start");
    assert_eq!(start.location_id, None);
    assert!(
        !serde_json::to_value(start)
            .expect("serialize start")
            .as_object()
            .is_some_and(|object| object.contains_key("location_id"))
    );
}

#[test]
fn location_payloads_round_trip_optional_metadata() {
    let location = Location {
        id: "berlin".to_owned(),
        label: "Berlin".to_owned(),
        country_code: Some("de".to_owned()),
        country_name: Some("Germany".to_owned()),
        city: Some("Berlin".to_owned()),
        tags: vec!["city".to_owned(), "fast".to_owned()],
    };
    let result = ListLocationsResult {
        locations: vec![location.clone()],
    };
    let value = serde_json::to_value(&result).expect("serialize locations");
    assert_eq!(value["locations"][0]["id"], "berlin");
    assert_eq!(value["locations"][0]["country_code"], "de");
    let decoded: ListLocationsResult =
        serde_json::from_value(value).expect("deserialize locations");
    assert_eq!(decoded.locations, vec![location]);

    let empty: ListLocationsResult = serde_json::from_value(json!({})).expect("empty result");
    assert!(empty.locations.is_empty());
}

#[test]
fn list_locations_params_redact_secrets_and_omit_absent_fields() {
    let params = ListLocationsParams {
        config: Map::from_iter([("region".to_owned(), Value::from("eu"))]),
        secrets: Map::from_iter([("token".to_owned(), Value::from("top-secret"))]),
        files_dir: None,
    };
    let value = serde_json::to_value(&params).expect("serialize params");
    assert_eq!(
        value,
        json!({"config": {"region": "eu"}, "secrets": {"token": "top-secret"}})
    );
    let debug = format!("{params:?}");
    assert!(!debug.contains("top-secret"));
    assert!(debug.contains("redacted"));

    let decoded: ListLocationsParams = serde_json::from_value(value).expect("deserialize params");
    assert_eq!(decoded, params);
}

#[test]
fn start_location_id_is_optional_on_the_wire() {
    let params = StartParams {
        location_id: Some("berlin".to_owned()),
        ..StartParams::default()
    };
    let value = serde_json::to_value(params).expect("serialize start");
    assert_eq!(value, json!({"config": {}, "location_id": "berlin"}));
    let decoded: StartParams = serde_json::from_value(value).expect("deserialize start");
    assert_eq!(decoded.location_id.as_deref(), Some("berlin"));
}
