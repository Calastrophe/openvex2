//! Read and write [OpenVEX](https://github.com/openvex/spec) documents with Serde.
//!
//! ```
//! use openvex2::{Document, Statement};
//!
//! let statement = Statement::fixed("CVE-2021-44228").with_product("pkg:generic/app@2.0.0");
//! let document = Document::new("https://example.org/vex/1", "Example", "2026-01-01T00:00:00Z")
//!     .with_statement(statement);
//!
//! let json = serde_json::to_string(&document)?;
//! assert_eq!(serde_json::from_str::<Document>(&json)?, document);
//! # Ok::<(), serde_json::Error>(())
//! ```
//!
//! Constructors turn vulnerability and product IDs into structured objects.
//! Use [`Vulnerability::Id`] and [`Product::Id`] to emit legacy strings.
//!
//! Deserialization rejects unknown `@context` values (see [`Context`]). It does
//! not validate timestamps, IRIs, or version-specific rules. Check status and
//! identity separately with [`Statement::validate_status`] and [`Product::validate_identity`].

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod de;
mod document;
mod label;
mod product;
mod statement;

pub use document::{Context, Document, Revision};
pub use product::{Component, IdentityError, Product};
pub use statement::{Justification, Statement, Status, StatusError, Vulnerability};
