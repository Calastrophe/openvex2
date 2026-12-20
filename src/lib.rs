//! Read and write [OpenVEX](https://github.com/openvex/spec) documents with Serde.
//!
//! ```
//! use openvex2::{Document, Statement};
//!
//! let statement = Statement::fixed("CVE-2021-44228").with_product("pkg:generic/app@2.0.0");
//! let document = Document::new("https://example.org/vex/1", "Example", "2026-01-01T00:00:00Z")
//!     .with_statement(statement);
//! document.validate()?;
//!
//! let json = serde_json::to_string(&document)?;
//! assert_eq!(serde_json::from_str::<Document>(&json)?, document);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! Constructors turn vulnerability and product IDs into structured objects.
//! Use [`Vulnerability::Id`] and [`Product::Id`] to emit strings in legacy
//! documents. [`Document::validate`] rejects these forms in v0.2.0 documents.
//!
//! Deserialization rejects unknown `@context` values (see [`Context`]) and
//! accepts legacy forms for round-tripping. Call [`Document::validate`] to
//! check a standalone document after reading or constructing it.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod de;
mod document;
mod label;
mod product;
mod statement;

pub use document::{Context, Document, Revision};
pub use product::{Component, Product};
pub use statement::{Justification, Statement, Status, Vulnerability};

/// A validation error for a document, statement, product, or component.
///
/// # Examples
///
/// ```
/// use openvex2::{Statement, Status, ValidationError};
///
/// let statement = Statement::new("CVE-2021-44228", Status::Affected);
/// assert_eq!(statement.validate_status(), Err(ValidationError::MissingAction));
/// ```
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[must_use]
#[non_exhaustive]
pub enum ValidationError {
    /// The legacy product identifier is empty or whitespace-only.
    #[error("legacy product identifier is blank")]
    BlankLegacyId,
    /// The component has no nonblank ID, identifier entry, or hash entry.
    #[error("component requires a nonblank @id, identifier entry, or hash entry")]
    MissingIdentity,
    /// A subcomponent has no usable identity information.
    #[error("subcomponents[{index}] requires a nonblank ID, identifier entry, or hash entry")]
    InvalidSubcomponent {
        /// Zero-based index of the subcomponent.
        index: usize,
    },
    /// An affected product needs remediation guidance.
    #[error("affected requires an action_statement")]
    MissingAction,
    /// An unaffected product needs an explanation.
    #[error("not_affected requires a justification or impact_statement")]
    MissingExplanation,
    /// A required text field is empty or whitespace-only.
    #[error("{field} is blank")]
    BlankField {
        /// OpenVEX field name.
        field: &'static str,
    },
    /// A standalone document requires at least one statement.
    #[error("a document requires at least one statement")]
    MissingStatements,
    /// A statement in a standalone document requires at least one product.
    #[error("a statement requires at least one product")]
    MissingProducts,
    /// An OpenVEX 0.2.0 document requires a positive integer revision.
    #[error("version must be a positive integer in OpenVEX 0.2.0")]
    InvalidRevision,
    /// A legacy field was used in an OpenVEX 0.2.0 document.
    #[error("{field} is a legacy field in OpenVEX 0.2.0")]
    LegacyField {
        /// OpenVEX field name.
        field: &'static str,
    },
    /// An OpenVEX 0.2.0 vulnerability or product was given as a string.
    #[error("{field} must be an object in OpenVEX 0.2.0")]
    ExpectedObject {
        /// OpenVEX field name.
        field: &'static str,
    },
    /// A statement failed validation within its document.
    #[error("statements[{index}]: {source}")]
    InvalidStatement {
        /// Zero-based index of the statement.
        index: usize,
        /// Reason the statement failed validation.
        source: Box<ValidationError>,
    },
    /// A product failed validation within its statement.
    #[error("statements[{statement_index}].products[{index}]: {source}")]
    InvalidProduct {
        /// Zero-based index of the statement.
        statement_index: usize,
        /// Zero-based index of the product in the statement.
        index: usize,
        /// Reason the product failed validation.
        source: Box<ValidationError>,
    },
}
