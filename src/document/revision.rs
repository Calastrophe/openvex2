use serde::{Deserialize, Serialize};

/// The author's revision of a document.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Revision {
    /// Numeric revision used since v0.0.2.
    Number(u64),
    /// Original v0.0.1 revision text.
    Text(String),
}
