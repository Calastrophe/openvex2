//! OpenVEX JSON round trips across supported contexts and wire formats.

use openvex2::{Document, Product, Statement, ValidationError};
use serde_json::{json, Value};

fn assert_round_trip(input: Value) -> Document {
    let document: Document = serde_json::from_value(input.clone()).expect("read OpenVEX document");
    assert_eq!(
        serde_json::to_value(&document).expect("write OpenVEX document"),
        input
    );
    document
}

#[test]
fn constructors_emit_structured_openvex_in_insertion_order() {
    let product = Product::new("pkg:generic/app@1").with_subcomponent("pkg:generic/lib@1");
    let document = Document::new(
        String::from("https://example.org/vex/1"),
        "Example",
        "2024-01-01T00:00:00Z",
    )
    .with_statement(Statement::affected("CVE-2021-44228", "Upgrade.").with_product(product))
    .with_statement(Statement::fixed("CVE-2021-44228").with_product("pkg:generic/app@2"));

    let expected = json!({
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": "https://example.org/vex/1",
        "author": "Example",
        "timestamp": "2024-01-01T00:00:00Z",
        "version": 1,
        "statements": [
            {
                "vulnerability": {"name": "CVE-2021-44228"},
                "status": "affected",
                "action_statement": "Upgrade.",
                "products": [{
                    "@id": "pkg:generic/app@1",
                    "subcomponents": [{"@id": "pkg:generic/lib@1"}]
                }]
            },
            {
                "vulnerability": {"name": "CVE-2021-44228"},
                "status": "fixed",
                "products": [{"@id": "pkg:generic/app@2"}]
            }
        ]
    });
    assert_eq!(serde_json::to_value(&document).unwrap(), expected);
    assert_eq!(
        serde_json::from_value::<Document>(expected).unwrap(),
        document
    );
}

#[test]
fn legacy_documents_round_trip_and_validate() {
    for (context, version) in [
        ("https://openvex.dev/ns", json!("1")),
        ("https://openvex.dev/ns/v0.0.1", json!("1")),
        ("https://openvex.dev/ns", json!(1)),
        ("https://openvex.dev/ns/v0.0.2", json!(1)),
    ] {
        let mut document = json!({
            "@context": context,
            "@id": "https://example.com/vex/legacy",
            "author": "Example Software",
            "timestamp": "2023-01-08T18:02:03.647787998-06:00",
            "version": version,
            "statements": [{
                "vulnerability": "EXAMPLE-2023-1",
                "vuln_description": "A dependency mishandles malformed input.",
                "products": ["pkg:generic/example@1.0.0"],
                "subcomponents": ["pkg:generic/dependency@2.0.0"],
                "status": "affected",
                "action_statement": "Upgrade to version 1.0.1.",
                "action_statement_timestamp": "2023-01-09T12:00:00Z"
            }]
        });
        if document["version"].is_string() {
            document["supplier"] = json!("Example Software");
        }
        assert_round_trip(document)
            .validate()
            .unwrap_or_else(|error| panic!("{context} document failed validation: {error}"));
    }
}

fn structured_document() -> Value {
    json!({
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": "https://example.com/vex/structured",
        "author": "Example Software",
        "role": "Document Creator",
        "timestamp": "2023-08-01T12:00:00Z",
        "last_updated": "2023-08-02T12:00:00Z",
        "version": 2,
        "tooling": "Example VEX Generator",
        "statements": [{
            "@id": "https://example.com/vex/structured#statement-1",
            "version": 2,
            "timestamp": "2023-08-01T12:00:00Z",
            "last_updated": "2023-08-02T12:00:00Z",
            "vulnerability": {
                "@id": "https://example.com/advisories/EXAMPLE-2023-1",
                "name": "EXAMPLE-2023-1",
                "description": "A dependency mishandles malformed input.",
                "aliases": ["ADVISORY-2023-1"]
            },
            "products": [{
                "@id": "pkg:generic/example@1.0.0",
                "identifiers": {"purl": "pkg:generic/example@1.0.0"},
                "hashes": {
                    "sha-256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
                },
                "subcomponents": [{
                    "identifiers": {"purl": "pkg:generic/dependency@2.0.0"}
                }]
            }],
            "supplier": "Example Software",
            "status": "not_affected",
            "status_notes": "Reviewed the dependency call sites.",
            "justification": "vulnerable_code_not_in_execute_path",
            "impact_statement": "The product never calls the affected parser."
        }]
    })
}

#[test]
fn structured_document_round_trips_and_validates() {
    assert_eq!(assert_round_trip(structured_document()).validate(), Ok(()));
}

#[test]
fn legacy_vulnerability_with_structured_products_round_trips() {
    let mut document = structured_document();
    document["statements"][0]["vulnerability"] = json!("EXAMPLE-2023-1");
    assert_round_trip(document);
}

#[test]
fn missing_status_explanation_is_reported_after_deserialization() {
    let statement: Statement = serde_json::from_value(json!({
        "vulnerability": {"name": "EXAMPLE-2023-1"},
        "status": "not_affected"
    }))
    .unwrap();

    assert_eq!(
        statement.validate_status(),
        Err(ValidationError::MissingExplanation)
    );
}
