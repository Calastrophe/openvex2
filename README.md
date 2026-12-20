<h1 align="center">openvex2</h1>

<p align="center">
  Read and write <a href="https://github.com/openvex/spec">OpenVEX</a> documents in Rust.
</p>

<p align="center">
  <a href="https://crates.io/crates/openvex2"><img src="https://img.shields.io/badge/crates.io-openvex2-e08821" alt="openvex2 on crates.io"></a>
  <a href="https://docs.rs/openvex2"><img src="https://img.shields.io/badge/docs.rs-API-2563eb" alt="API documentation on docs.rs"></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/MSRV-1.71-b45309?logo=rust" alt="Minimum Rust version 1.71"></a>
  <a href="#license"><img src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-0f766e" alt="MIT or Apache 2.0"></a>
</p>

## Quickstart

Add `openvex2` and a Serde format such as JSON.

```sh
cargo add openvex2 serde_json
```

```rust
use openvex2::{Document, Statement};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let statement = Statement::fixed("CVE-2021-44228").with_product("pkg:generic/app@2.0.0");
    let document = Document::new("https://example.org/vex/1", "Example", "2026-01-01T00:00:00Z")
        .with_statement(statement);

    document.validate()?;
    serde_json::to_writer_pretty(std::io::stdout().lock(), &document)?;
    Ok(())
}
```

To read a document, use `serde_json::from_reader` and call `Document::validate()`
on the result. From this repository, pipe the [writer](examples/create.rs)
into the [reader](examples/read.rs).

```sh
cargo run --quiet --example create | cargo run --quiet --example read
```

## Reading and validating documents

Constructors produce OpenVEX v0.2.0 documents with structured products and
vulnerabilities. The reader also accepts v0.0.1, v0.0.2 and unversioned
contexts. Unknown contexts are rejected. Unknown fields are discarded during
deserialization, so keep the original input if you need to preserve extensions.

Call `Document::validate()` to check a standalone document. It reports the
first `ValidationError`. Deserialization accepts legacy string IDs even in
v0.2.0 documents, where validation requires structured objects. Validation
does not check IRI or timestamp syntax.

For embedded statements that inherit products from an enclosing format,
call `validate_status()` on the statement and `validate_identity()` on each
resolved product.

`Statement::effective_timestamp(&document)` falls back to the document timestamp.
`Statement::products()` returns an empty slice when products are omitted.
`Product::id()` returns the legacy ID or explicit `@id`. Products identified
only by identifiers or hashes have no explicit ID.

## License

Licensed under [MIT](LICENSE-MIT) or [Apache 2.0](LICENSE-APACHE), at your option.
