use thiserror::Error;

/// Missing information required by a statement's status.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Error)]
#[must_use]
#[non_exhaustive]
pub enum StatusError {
    /// An affected product needs remediation guidance.
    #[error("affected requires an action_statement")]
    MissingAction,
    /// An unaffected product needs an explanation.
    #[error("not_affected requires a justification or impact_statement")]
    MissingExplanation,
}
