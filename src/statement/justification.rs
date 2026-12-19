use crate::label::string_enum;

string_enum! {
    /// Reason for a `not_affected` assessment.
    #[non_exhaustive]
    #[serde(rename_all = "snake_case")]
    pub enum Justification {
        /// The component is absent.
        ComponentNotPresent,
        /// The component lacks the vulnerable code.
        VulnerableCodeNotPresent,
        /// The vulnerable code cannot be reached.
        VulnerableCodeNotInExecutePath,
        /// An adversary cannot control the vulnerable code.
        VulnerableCodeCannotBeControlledByAdversary,
        /// Built-in protections prevent exploitation.
        InlineMitigationsAlreadyExist,
    }
}
