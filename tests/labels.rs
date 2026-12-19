//! Wire format checks for OpenVEX labels.

use openvex2::{Context, Justification, Status};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::{json, Value};
use std::fmt::Debug;

fn assert_label<T>(input: &str, canonical: &str, expected: T)
where
    T: Debug + DeserializeOwned + PartialEq + Serialize,
{
    assert_eq!(
        serde_json::from_str::<T>(&json!(input).to_string()).unwrap(),
        expected
    );
    assert_eq!(serde_json::to_value(expected).unwrap(), json!(canonical));
}

fn assert_invalid_labels<T: DeserializeOwned>(valid_label: &str) {
    let tagged = json!({ (valid_label): null });
    assert!(
        serde_json::from_value::<T>(tagged.clone()).is_err(),
        "{tagged}"
    );

    for wire in [
        tagged,
        json!([valid_label]),
        json!(0),
        json!(false),
        Value::Null,
        json!("unknown"),
    ] {
        assert!(
            serde_json::from_str::<T>(&wire.to_string()).is_err(),
            "{wire}"
        );
    }
}

#[test]
fn context_accepts_only_known_strings() {
    for (label, context) in [
        ("https://openvex.dev/ns", Context::Unversioned),
        ("https://openvex.dev/ns/v0.0.1", Context::V0_0_1),
        ("https://openvex.dev/ns/v0.0.2", Context::V0_0_2),
        ("https://openvex.dev/ns/v0.2.0", Context::V0_2_0),
    ] {
        assert_label(label, label, context);
        assert_label(&format!("{}/", label), label, context);
    }
    assert_invalid_labels::<Context>("https://openvex.dev/ns");
}

#[test]
fn status_accepts_only_known_strings() {
    for (label, status) in [
        ("not_affected", Status::NotAffected),
        ("affected", Status::Affected),
        ("fixed", Status::Fixed),
        ("under_investigation", Status::UnderInvestigation),
    ] {
        assert_label(label, label, status);
    }
    assert_invalid_labels::<Status>("affected");
}

#[test]
fn justification_accepts_only_known_strings() {
    for (label, justification) in [
        ("component_not_present", Justification::ComponentNotPresent),
        (
            "vulnerable_code_not_present",
            Justification::VulnerableCodeNotPresent,
        ),
        (
            "vulnerable_code_not_in_execute_path",
            Justification::VulnerableCodeNotInExecutePath,
        ),
        (
            "vulnerable_code_cannot_be_controlled_by_adversary",
            Justification::VulnerableCodeCannotBeControlledByAdversary,
        ),
        (
            "inline_mitigations_already_exist",
            Justification::InlineMitigationsAlreadyExist,
        ),
    ] {
        assert_label(label, label, justification);
    }
    assert_invalid_labels::<Justification>("component_not_present");
}
