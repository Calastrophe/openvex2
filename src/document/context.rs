use crate::label::string_enum;

string_enum! {
    /// The JSON-LD namespace declared by an OpenVEX document.
    #[non_exhaustive]
    pub enum Context {
        /// Shared by early v0.0.1 and v0.0.2 documents.
        #[serde(rename = "https://openvex.dev/ns", alias = "https://openvex.dev/ns/")]
        Unversioned,
        /// The original string-based format.
        #[serde(
            rename = "https://openvex.dev/ns/v0.0.1",
            alias = "https://openvex.dev/ns/v0.0.1/"
        )]
        V0_0_1,
        /// Legacy statements with integer document revisions.
        #[serde(
            rename = "https://openvex.dev/ns/v0.0.2",
            alias = "https://openvex.dev/ns/v0.0.2/"
        )]
        V0_0_2,
        /// Structured products and vulnerabilities.
        #[serde(
            rename = "https://openvex.dev/ns/v0.2.0",
            alias = "https://openvex.dev/ns/v0.2.0/"
        )]
        V0_2_0,
    }
}
