//! Explicit identity validation for products and components.

use openvex2::{Component, Product, ValidationError};
use serde_json::json;

#[test]
fn legacy_product_requires_a_nonblank_id() {
    assert_eq!(
        Product::Id("pkg:generic/app@1".into()).validate_identity(),
        Ok(())
    );

    for id in ["", " \t\n"] {
        let product: Product = serde_json::from_value(json!(id)).unwrap();
        assert_eq!(
            product.validate_identity(),
            Err(ValidationError::BlankLegacyId)
        );
    }
}

#[test]
fn each_identity_source_can_identify_a_component() {
    for value in [
        json!({"@id": "pkg:generic/app@1"}),
        json!({"@id": " ", "identifiers": {"purl": "pkg:generic/app@1", " ": "ignored"}}),
        json!({"hashes": {"sha-256": "abc"}}),
    ] {
        let component: Component = serde_json::from_value(value.clone()).unwrap();
        let product: Product = serde_json::from_value(value).unwrap();
        assert_eq!(component.validate_identity(), Ok(()));
        assert_eq!(product.validate_identity(), Ok(()));
    }
}

#[test]
fn empty_or_blank_fields_do_not_supply_an_identity() {
    for value in [
        json!({}),
        json!({"identifer": "pkg:generic/example@1.0"}),
        json!({"@id": " \t", "supplier": "Example Software"}),
        json!({"identifiers": {}, "hashes": {}}),
        json!({"identifiers": {"purl": " ", " ": "pkg:generic/app@1"}}),
        json!({"hashes": {"sha-256": " ", " ": "abc"}}),
    ] {
        let component: Component = serde_json::from_value(value.clone()).unwrap();
        let product: Product = serde_json::from_value(value).unwrap();
        assert_eq!(
            component.validate_identity(),
            Err(ValidationError::MissingIdentity)
        );
        assert_eq!(
            product.validate_identity(),
            Err(ValidationError::MissingIdentity)
        );
    }
}

#[test]
fn structured_product_validates_its_subcomponents() {
    let mut value = json!({
        "@id": "pkg:generic/app@1",
        "subcomponents": [
            {"identifiers": {"purl": "pkg:generic/library@1"}},
            {"supplier": "Example Software"},
            {}
        ]
    });
    let product: Product = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(
        product.validate_identity(),
        Err(ValidationError::InvalidSubcomponent { index: 1 })
    );

    value["subcomponents"][1]["@id"] = json!("pkg:generic/library@2");
    value["subcomponents"][2]["@id"] = json!("pkg:generic/library@3");
    let product: Product = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(product.validate_identity(), Ok(()));

    value["@id"] = json!(" ");
    let product: Product = serde_json::from_value(value).unwrap();
    assert_eq!(
        product.validate_identity(),
        Err(ValidationError::MissingIdentity)
    );
}
