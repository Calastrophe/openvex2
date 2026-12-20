mod component;

pub use component::Component;

use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer, Serialize};

use crate::de::StringOrMap;
use crate::ValidationError;

/// A product addressed by a statement.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(untagged)]
#[non_exhaustive]
pub enum Product {
    /// A product identifier in the legacy format.
    Id(String),
    /// A v0.2.0 product with optional nested components.
    Details {
        /// Identity of the product itself.
        #[serde(flatten)]
        component: Component,
        /// Components to which the assessment applies.
        #[serde(skip_serializing_if = "Option::is_none")]
        subcomponents: Option<Vec<Component>>,
    },
}

impl<'de> Deserialize<'de> for Product {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // Flattening Component would buffer its fields and lose their input positions.
        #[derive(Deserialize)]
        struct Details {
            #[serde(rename = "@id")]
            id: Option<String>,
            identifiers: Option<BTreeMap<String, String>>,
            hashes: Option<BTreeMap<String, String>>,
            supplier: Option<String>,
            subcomponents: Option<Vec<Component>>,
        }

        Ok(match StringOrMap::<Details>::deserialize(deserializer)? {
            StringOrMap::String(id) => Self::Id(id),
            StringOrMap::Map(details) => Self::Details {
                component: Component {
                    id: details.id,
                    identifiers: details.identifiers,
                    hashes: details.hashes,
                    supplier: details.supplier,
                },
                subcomponents: details.subcomponents,
            },
        })
    }
}

impl Product {
    /// Creates a structured product with the given `@id`.
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Component::new(id).into()
    }

    /// Returns the legacy identifier or the structured product's explicit `@id`, if present.
    pub fn id(&self) -> Option<&str> {
        match self {
            Self::Id(id) => Some(id),
            Self::Details { component, .. } => component.id.as_deref(),
        }
    }

    /// Appends a subcomponent, converting a legacy product ID to an `@id`.
    #[must_use]
    pub fn with_subcomponent(self, subcomponent: impl Into<Component>) -> Self {
        let (component, mut subcomponents) = match self {
            Self::Id(id) => (Component::new(id), None),
            Self::Details {
                component,
                subcomponents,
            } => (component, subcomponents),
        };
        subcomponents
            .get_or_insert_with(Vec::new)
            .push(subcomponent.into());
        Self::Details {
            component,
            subcomponents,
        }
    }

    /// Checks that this product and each of its subcomponents have an identity.
    ///
    /// # Errors
    ///
    /// Reports a blank legacy ID or the first product or subcomponent that
    /// fails [`Component::validate_identity`].
    pub fn validate_identity(&self) -> Result<(), ValidationError> {
        match self {
            Self::Id(id) if id.trim().is_empty() => return Err(ValidationError::BlankLegacyId),
            Self::Id(_) => {}
            Self::Details {
                component,
                subcomponents,
            } => {
                component.validate_identity()?;
                for (index, subcomponent) in subcomponents.iter().flatten().enumerate() {
                    subcomponent
                        .validate_identity()
                        .map_err(|_| ValidationError::InvalidSubcomponent { index })?;
                }
            }
        }
        Ok(())
    }
}

impl From<String> for Product {
    fn from(id: String) -> Self {
        Self::new(id)
    }
}

impl From<&str> for Product {
    fn from(id: &str) -> Self {
        Self::new(id)
    }
}

impl From<Component> for Product {
    fn from(component: Component) -> Self {
        Self::Details {
            component,
            subcomponents: None,
        }
    }
}
