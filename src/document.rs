mod context;
mod revision;

pub use context::Context;
pub use revision::Revision;

use crate::Statement;
use serde::{Deserialize, Serialize};

/// A collection of vulnerability assessments from one author.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Document {
    /// OpenVEX format specified by `@context`.
    #[serde(rename = "@context")]
    pub context: Context,
    /// Document IRI.
    #[serde(rename = "@id")]
    pub id: String,
    /// Identity of the issuer.
    pub author: String,
    /// Author's role.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// Issuance time in RFC 3339 format.
    pub timestamp: String,
    /// Most recent modification time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_updated: Option<String>,
    /// Author's revision number or legacy revision text.
    pub version: Revision,
    /// How the document was generated.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tooling: Option<String>,
    /// Document-level supplier in v0.0.1.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supplier: Option<String>,
    /// Assessments made by the issuer.
    pub statements: Vec<Statement>,
}

impl Document {
    /// Creates an empty OpenVEX 0.2.0 document at revision 1.
    ///
    /// Supply an RFC 3339 timestamp and add at least one statement with [`Self::with_statement`].
    #[must_use]
    pub fn new(
        id: impl Into<String>,
        author: impl Into<String>,
        timestamp: impl Into<String>,
    ) -> Self {
        Self {
            context: Context::V0_2_0,
            id: id.into(),
            author: author.into(),
            role: None,
            timestamp: timestamp.into(),
            last_updated: None,
            version: Revision::Number(1),
            tooling: None,
            supplier: None,
            statements: Vec::new(),
        }
    }

    /// Appends a statement to this document.
    #[must_use]
    pub fn with_statement(mut self, statement: Statement) -> Self {
        self.statements.push(statement);
        self
    }
}
