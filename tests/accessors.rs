//! Borrowed views of OpenVEX statements and their identifiers.

use openvex2::{Document, Product, Statement, Vulnerability};
use serde_json::json;

#[test]
fn effective_timestamp_prefers_the_statement_and_falls_back_to_the_document() {
    let document = Document::new("https://example.com/vex", "Example", "2024-01-01T00:00:00Z");
    let mut statement = Statement::fixed("CVE-2024-1234");
    assert_eq!(statement.effective_timestamp(&document), document.timestamp);

    statement.timestamp = Some("2024-01-02T00:00:00Z".into());
    assert_eq!(
        statement.effective_timestamp(&document),
        "2024-01-02T00:00:00Z"
    );
}

#[test]
fn products_returns_an_empty_slice_when_omitted_and_preserves_order() {
    let statement = Statement::fixed("CVE-2024-1234");
    assert!(statement.products().is_empty());

    let legacy = Product::Id("pkg:generic/legacy@1".into());
    let structured_id = "pkg:generic/structured@2";
    let statement = statement
        .with_product(legacy.clone())
        .with_product(structured_id);
    assert_eq!(statement.products(), &[legacy, Product::new(structured_id)]);
}

#[test]
fn vulnerability_name_uses_the_primary_identifier_in_both_formats() {
    let legacy = Vulnerability::Id("CVE-2024-1234".into());
    let structured: Vulnerability = serde_json::from_value(json!({
        "@id": "https://example.com/vulnerabilities/1234",
        "name": "CVE-2024-1234",
        "aliases": ["EXAMPLE-1234"]
    }))
    .unwrap();
    assert_eq!(legacy.name(), "CVE-2024-1234");
    assert_eq!(structured.name(), "CVE-2024-1234");
}

#[test]
fn product_id_uses_the_legacy_string_or_explicit_at_id() {
    let legacy = Product::Id("pkg:generic/legacy@1".into());
    let structured = Product::new("pkg:generic/structured@2");
    let identifiers_only: Product = serde_json::from_value(json!({
        "identifiers": {"purl": "pkg:generic/other@3"},
        "subcomponents": [{"@id": "pkg:generic/subcomponent@4"}]
    }))
    .unwrap();
    assert_eq!(legacy.id(), Some("pkg:generic/legacy@1"));
    assert_eq!(structured.id(), Some("pkg:generic/structured@2"));
    assert_eq!(identifiers_only.id(), None);
}
