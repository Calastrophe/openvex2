mod context;
mod revision;

pub use context::Context;
pub use revision::Revision;

use serde::{Deserialize, Serialize};

use crate::{Product, Statement, ValidationError, Vulnerability};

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

    /// Checks that the document can stand alone, with at least one statement
    /// and at least one identifiable product per statement.
    ///
    /// Checks required text, effective statement timestamps, and status
    /// requirements. OpenVEX 0.2.0 also requires a positive integer document
    /// revision, structured vulnerabilities and products, and current fields.
    /// Legacy contexts accept both legacy and structured forms. Text revisions
    /// and legacy subcomponent IDs must be nonblank.
    ///
    /// Timestamp and identifier checks require nonblank text and leave format
    /// checks to the caller. Embedded statements that rely on another document
    /// for products should be checked in that context.
    ///
    /// # Errors
    ///
    /// Returns the first validation error. Statement and product errors carry
    /// their zero-based indices in the document.
    pub fn validate(&self) -> Result<(), ValidationError> {
        require_text("@id", &self.id)?;
        require_text("author", &self.author)?;
        require_text("timestamp", &self.timestamp)?;
        if self.statements.is_empty() {
            return Err(ValidationError::MissingStatements);
        }

        let current = self.context == Context::V0_2_0;
        if current {
            if !matches!(self.version, Revision::Number(1..)) {
                return Err(ValidationError::InvalidRevision);
            }
            if self.supplier.is_some() {
                return Err(ValidationError::LegacyField { field: "supplier" });
            }
        } else if let Revision::Text(version) = &self.version {
            require_text("version", version)?;
        }

        for (statement_index, statement) in self.statements.iter().enumerate() {
            self.validate_statement(statement).map_err(|source| {
                ValidationError::InvalidStatement {
                    index: statement_index,
                    source: Box::new(source),
                }
            })?;

            for (index, product) in statement.products().iter().enumerate() {
                let result = if current && matches!(product, Product::Id(_)) {
                    Err(ValidationError::ExpectedObject { field: "product" })
                } else {
                    product.validate_identity()
                };
                result.map_err(|source| ValidationError::InvalidProduct {
                    statement_index,
                    index,
                    source: Box::new(source),
                })?;
            }
        }
        Ok(())
    }

    fn validate_statement(&self, statement: &Statement) -> Result<(), ValidationError> {
        let current = self.context == Context::V0_2_0;
        let (name_field, name) = match &statement.vulnerability {
            Vulnerability::Id(_) if current => {
                return Err(ValidationError::ExpectedObject {
                    field: "vulnerability",
                });
            }
            Vulnerability::Id(id) => ("vulnerability", id),
            Vulnerability::Details { name, .. } => ("vulnerability.name", name),
        };

        if current && statement.vuln_description.is_some() {
            return Err(ValidationError::LegacyField {
                field: "vuln_description",
            });
        }
        if let Some(subcomponents) = &statement.subcomponents {
            if current {
                return Err(ValidationError::LegacyField {
                    field: "subcomponents",
                });
            }
            if let Some(index) = subcomponents.iter().position(|id| id.trim().is_empty()) {
                return Err(ValidationError::InvalidSubcomponent { index });
            }
        }

        require_text(name_field, name)?;
        require_text("timestamp", statement.effective_timestamp(self))?;
        if statement.products().is_empty() {
            return Err(ValidationError::MissingProducts);
        }
        statement.validate_status()
    }
}

fn require_text(field: &'static str, value: &str) -> Result<(), ValidationError> {
    if value.trim().is_empty() {
        return Err(ValidationError::BlankField { field });
    }
    Ok(())
}
