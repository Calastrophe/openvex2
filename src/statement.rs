mod justification;
mod status;
mod vulnerability;

pub use justification::Justification;
pub use status::Status;
pub use vulnerability::Vulnerability;

use crate::{Document, Product, ValidationError};
use serde::{Deserialize, Serialize};

/// An assessment of a vulnerability for one or more products.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Statement {
    /// Statement IRI.
    #[serde(rename = "@id")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Revision of this assessment.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<u64>,
    /// Vulnerability being assessed.
    pub vulnerability: Vulnerability,
    /// Legacy description supplied alongside a string identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vuln_description: Option<String>,
    /// When the assessment became known. If absent, use the document timestamp.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    /// Most recent change to the assessment.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_updated: Option<String>,
    /// Products in scope. An enclosing document may supply them when omitted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub products: Option<Vec<Product>>,
    /// Legacy subcomponent identifiers shared across the products.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subcomponents: Option<Vec<String>>,
    /// Assessment outcome.
    pub status: Status,
    /// Supplier of the product or component.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supplier: Option<String>,
    /// How the outcome was determined.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_notes: Option<String>,
    /// Reason the vulnerability does not affect the products.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub justification: Option<Justification>,
    /// Explanation of the impact on the products.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub impact_statement: Option<String>,
    /// Recommended action for affected users.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action_statement: Option<String>,
    /// Time the recommended action was issued.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action_statement_timestamp: Option<String>,
}

impl Statement {
    /// Creates a statement with only its vulnerability and status set.
    ///
    /// Use [`Self::validate_status`] to check the supporting information.
    #[must_use]
    pub fn new(vulnerability: impl Into<Vulnerability>, status: Status) -> Self {
        Self {
            id: None,
            version: None,
            vulnerability: vulnerability.into(),
            vuln_description: None,
            timestamp: None,
            last_updated: None,
            products: None,
            subcomponents: None,
            status,
            supplier: None,
            status_notes: None,
            justification: None,
            impact_statement: None,
            action_statement: None,
            action_statement_timestamp: None,
        }
    }

    /// Creates an affected statement with a recommended action.
    #[must_use]
    pub fn affected(vulnerability: impl Into<Vulnerability>, action: impl Into<String>) -> Self {
        let mut statement = Self::new(vulnerability, Status::Affected);
        statement.action_statement = Some(action.into());
        statement
    }

    /// Records why the products are unaffected using a standard justification.
    #[must_use]
    pub fn not_affected(
        vulnerability: impl Into<Vulnerability>,
        justification: Justification,
    ) -> Self {
        let mut statement = Self::new(vulnerability, Status::NotAffected);
        statement.justification = Some(justification);
        statement
    }

    /// Explains in free text why the products are unaffected.
    #[must_use]
    pub fn not_affected_with_impact(
        vulnerability: impl Into<Vulnerability>,
        impact: impl Into<String>,
    ) -> Self {
        let mut statement = Self::new(vulnerability, Status::NotAffected);
        statement.impact_statement = Some(impact.into());
        statement
    }

    /// Records that the products contain a fix.
    #[must_use]
    pub fn fixed(vulnerability: impl Into<Vulnerability>) -> Self {
        Self::new(vulnerability, Status::Fixed)
    }

    /// Creates a statement for an assessment that is still in progress.
    #[must_use]
    pub fn under_investigation(vulnerability: impl Into<Vulnerability>) -> Self {
        Self::new(vulnerability, Status::UnderInvestigation)
    }

    /// Returns the statement timestamp, falling back to the document timestamp if omitted.
    #[must_use]
    pub fn effective_timestamp<'a>(&'a self, document: &'a Document) -> &'a str {
        self.timestamp.as_deref().unwrap_or(&document.timestamp)
    }

    /// Returns the products listed on this statement, or an empty slice if omitted.
    #[must_use]
    pub fn products(&self) -> &[Product] {
        self.products.as_deref().unwrap_or_default()
    }

    /// Appends a product to this assessment.
    #[must_use]
    pub fn with_product(mut self, product: impl Into<Product>) -> Self {
        self.products
            .get_or_insert_with(Vec::new)
            .push(product.into());
        self
    }

    /// Checks the supporting information required by the status.
    ///
    /// # Errors
    ///
    /// `affected` requires a nonblank action statement. `not_affected` requires
    /// a justification or a nonblank impact statement.
    pub fn validate_status(&self) -> Result<(), ValidationError> {
        fn blank(text: Option<&str>) -> bool {
            text.unwrap_or_default().trim().is_empty()
        }

        match self.status {
            Status::Affected if blank(self.action_statement.as_deref()) => {
                Err(ValidationError::MissingAction)
            }
            Status::NotAffected
                if self.justification.is_none() && blank(self.impact_statement.as_deref()) =>
            {
                Err(ValidationError::MissingExplanation)
            }
            _ => Ok(()),
        }
    }
}
