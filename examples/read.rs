//! Read a document with `cargo run --example read < document.json`.

use std::error::Error;
use std::io;

use openvex2::Document;

fn main() -> Result<(), Box<dyn Error>> {
    let document: Document = serde_json::from_reader(io::stdin().lock())?;

    for statement in &document.statements {
        statement.validate_status()?;
        for product in statement.products.iter().flatten() {
            product.validate_identity()?;
        }
    }

    println!("{} ({} statements)", document.id, document.statements.len());
    Ok(())
}
