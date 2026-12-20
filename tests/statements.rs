//! Construction of OpenVEX statements and vulnerabilities.

use openvex2::{Justification, Statement, Status, ValidationError, Vulnerability};
use serde_json::json;

const VULNERABILITY: &str = "CVE-2024-1234";

#[test]
fn bare_statement_leaves_optional_fields_unset() {
    let statement = Statement::new(Vulnerability::Id(VULNERABILITY.into()), Status::Affected);
    assert_eq!(
        statement.validate_status(),
        Err(ValidationError::MissingAction)
    );
    assert_eq!(
        serde_json::to_value(statement).unwrap(),
        json!({"vulnerability": VULNERABILITY, "status": "affected"})
    );
}

#[test]
fn status_constructors_supply_the_requested_supporting_fields() {
    let affected = Statement::affected(VULNERABILITY, String::from("Upgrade to 2.0."));
    assert_eq!(affected.status, Status::Affected);
    assert_eq!(
        affected.action_statement.as_deref(),
        Some("Upgrade to 2.0.")
    );
    assert_eq!(affected.validate_status(), Ok(()));

    let unaffected = Statement::not_affected(VULNERABILITY, Justification::ComponentNotPresent);
    assert_eq!(unaffected.status, Status::NotAffected);
    assert_eq!(
        unaffected.justification,
        Some(Justification::ComponentNotPresent)
    );
    assert_eq!(unaffected.impact_statement, None);
    assert_eq!(unaffected.validate_status(), Ok(()));

    let unaffected = Statement::not_affected_with_impact(VULNERABILITY, "The parser is disabled.");
    assert_eq!(unaffected.status, Status::NotAffected);
    assert_eq!(unaffected.justification, None);
    assert_eq!(
        unaffected.impact_statement.as_deref(),
        Some("The parser is disabled.")
    );
    assert_eq!(unaffected.validate_status(), Ok(()));

    let fixed = Statement::fixed(VULNERABILITY.to_owned());
    assert_eq!(fixed.status, Status::Fixed);
    assert_eq!(fixed.validate_status(), Ok(()));

    let investigation = Statement::under_investigation(Vulnerability::new(VULNERABILITY));
    assert_eq!(investigation.status, Status::UnderInvestigation);
    assert_eq!(investigation.validate_status(), Ok(()));
}

#[test]
fn status_validation_remains_explicit_for_blank_supporting_fields() {
    let affected = Statement::affected(VULNERABILITY, " ");
    assert_eq!(affected.action_statement.as_deref(), Some(" "));
    assert_eq!(
        affected.validate_status(),
        Err(ValidationError::MissingAction)
    );

    let unaffected = Statement::not_affected_with_impact(VULNERABILITY, " ");
    assert_eq!(unaffected.impact_statement.as_deref(), Some(" "));
    assert_eq!(
        unaffected.validate_status(),
        Err(ValidationError::MissingExplanation)
    );
}
