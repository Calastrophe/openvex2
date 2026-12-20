//! Read a document with `cargo run --example read < document.json`.

use std::error::Error;
use std::io;

use openvex2::Document;

fn main() -> Result<(), Box<dyn Error>> {
    let document: Document = serde_json::from_reader(io::stdin().lock())?;
    document.validate()?;

    println!("{} ({} statements)", document.id, document.statements.len());
    for statement in &document.statements {
        println!(
            "{} {:?} at {}",
            statement.vulnerability.name(),
            statement.status,
            statement.effective_timestamp(&document)
        );
        for product in statement.products() {
            println!("  {}", product.id().unwrap_or("(no explicit @id)"));
        }
    }
    Ok(())
}
