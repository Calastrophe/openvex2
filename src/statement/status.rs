use crate::label::string_enum;

string_enum! {
    /// Exploitability of a vulnerability in the assessed products.
    #[non_exhaustive]
    #[serde(rename_all = "snake_case")]
    pub enum Status {
        /// No remediation is required.
        NotAffected,
        /// Users should take action.
        Affected,
        /// The products contain a fix.
        Fixed,
        /// The assessment is incomplete.
        UnderInvestigation,
    }
}
