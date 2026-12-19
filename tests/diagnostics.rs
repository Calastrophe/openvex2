//! Deserialization errors for malformed OpenVEX objects.

use openvex2::{Product, Vulnerability};

#[test]
fn vulnerability_object_reports_missing_name() {
    let error = serde_json::from_str::<Vulnerability>(r#"{"@id":"x"}"#).unwrap_err();

    assert!(
        error.to_string().contains("missing field `name`"),
        "{error}"
    );
}

#[test]
fn product_object_reports_the_location_of_a_malformed_hash() {
    let error = serde_json::from_str::<Product>(
        r#"{
            "hashes": {
                "sha-256": 1
            }
        }"#,
    )
    .unwrap_err();

    let message = error.to_string();
    assert!(message.contains("invalid type: integer"), "{message}");
    assert!(message.contains("expected a string"), "{message}");
    assert_eq!(error.line(), 3, "{message}");
}

#[test]
fn structured_objects_ignore_unknown_fields() {
    let product = serde_json::from_str::<Product>(r#"{"@id":"x","extra":{"key":[1]}}"#).unwrap();
    let vulnerability =
        serde_json::from_str::<Vulnerability>(r#"{"name":"x","extra":{"key":[1]}}"#).unwrap();

    assert_eq!(product, Product::new("x"));
    assert_eq!(vulnerability, Vulnerability::new("x"));
}
