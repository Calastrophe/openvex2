use thiserror::Error;

/// A product or component lacks usable identity information.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[must_use]
#[non_exhaustive]
pub enum IdentityError {
    /// The legacy product identifier is empty or whitespace-only.
    #[error("legacy product identifier is blank")]
    BlankLegacyId,
    /// The component has no nonblank ID, identifier entry, or hash entry.
    #[error("component requires a nonblank @id, identifier entry, or hash entry")]
    MissingIdentity,
    /// A subcomponent has no usable identity information.
    #[error("subcomponents[{index}] requires a nonblank @id, identifier entry, or hash entry")]
    InvalidSubcomponent {
        /// Zero-based index of the subcomponent.
        index: usize,
    },
}
