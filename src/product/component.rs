use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::ValidationError;

/// Software identity shared by a product and its subcomponents.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, Default)]
pub struct Component {
    /// Component IRI.
    #[serde(rename = "@id")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Software identifiers keyed by type, such as `purl` or `cpe23`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identifiers: Option<BTreeMap<String, String>>,
    /// Digests keyed by algorithm name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hashes: Option<BTreeMap<String, String>>,
    /// Supplier of this component.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supplier: Option<String>,
}

impl Component {
    /// Creates a component with the given `@id`.
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            id: Some(id.into()),
            ..Self::default()
        }
    }

    /// Checks whether the component has a usable identity.
    ///
    /// # Errors
    ///
    /// Requires a nonblank `@id` or an identifier or hash with a nonblank key and value.
    pub fn validate_identity(&self) -> Result<(), ValidationError> {
        fn has_nonblank_entry(entries: Option<&BTreeMap<String, String>>) -> bool {
            entries.is_some_and(|entries| {
                entries
                    .iter()
                    .any(|(key, value)| !key.trim().is_empty() && !value.trim().is_empty())
            })
        }

        if self.id.as_ref().is_some_and(|id| !id.trim().is_empty())
            || has_nonblank_entry(self.identifiers.as_ref())
            || has_nonblank_entry(self.hashes.as_ref())
        {
            Ok(())
        } else {
            Err(ValidationError::MissingIdentity)
        }
    }
}

impl From<String> for Component {
    fn from(id: String) -> Self {
        Self::new(id)
    }
}

impl From<&str> for Component {
    fn from(id: &str) -> Self {
        Self::new(id)
    }
}
