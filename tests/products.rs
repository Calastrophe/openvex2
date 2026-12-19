//! Wire format checks for product and component construction.

use openvex2::{Component, Product};
use serde_json::json;

#[test]
fn appending_subcomponents_preserves_component_identity_and_order() {
    let mut expected = json!({
        "identifiers": {"purl": "pkg:generic/app@1"},
        "hashes": {"sha-256": "abc"},
        "supplier": "Example Software"
    });
    let component: Component = serde_json::from_value(expected.clone()).unwrap();
    let product = Product::from(component)
        .with_subcomponent("pkg:generic/library@1")
        .with_subcomponent("pkg:generic/library@2".to_owned());
    expected["subcomponents"] = json!([
        {"@id": "pkg:generic/library@1"},
        {"@id": "pkg:generic/library@2"}
    ]);
    assert_eq!(serde_json::to_value(product).unwrap(), expected);
}

#[test]
fn appending_a_subcomponent_promotes_a_legacy_product() {
    let legacy = Product::Id("pkg:generic/app@1".into());
    let product = legacy.with_subcomponent(Component::new("pkg:generic/library@1"));
    assert_eq!(
        serde_json::to_value(product).unwrap(),
        json!({
            "@id": "pkg:generic/app@1",
            "subcomponents": [{"@id": "pkg:generic/library@1"}]
        })
    );
}
