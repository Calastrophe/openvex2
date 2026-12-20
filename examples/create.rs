//! Write an OpenVEX document with `cargo run --example create`.

use std::io::{self, Write};

use openvex2::{Document, Product, Statement};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let vulnerability = "EXAMPLE-2026-001";
    let affected =
        Product::new("pkg:generic/app@1.0.0").with_subcomponent("pkg:generic/parser@1.2.0");

    let document = Document::new(
        "https://example.org/vex/1",
        "Example",
        "2026-01-01T00:00:00Z",
    )
    .with_statement(
        Statement::affected(vulnerability, "Upgrade to app 1.0.1.").with_product(affected),
    )
    .with_statement(Statement::fixed(vulnerability).with_product("pkg:generic/app@1.0.1"));

    document.validate()?;
    let mut stdout = io::stdout().lock();
    serde_json::to_writer_pretty(&mut stdout, &document)?;
    writeln!(stdout)?;
    Ok(())
}
