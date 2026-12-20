//! Standalone document validation errors.

use std::error::Error;

use openvex2::ValidationError::{
    BlankField, ExpectedObject, InvalidProduct, InvalidRevision, InvalidStatement,
    InvalidSubcomponent, LegacyField, MissingAction, MissingProducts, MissingStatements,
};
use openvex2::{
    Component, Context, Document, Product, Revision, Statement, ValidationError, Vulnerability,
};

fn statement() -> Statement {
    Statement::fixed("CVE-2021-44228").with_product("pkg:generic/app@2")
}

fn document() -> Document {
    Document::new(
        "https://example.org/vex/1",
        "Example",
        "2026-01-01T00:00:00Z",
    )
    .with_statement(statement())
}

fn statement_error(index: usize, source: ValidationError) -> ValidationError {
    InvalidStatement {
        index,
        source: Box::new(source),
    }
}

#[test]
fn requires_document_metadata_and_a_statement() {
    let check_blank = |field, doc: Document| {
        assert_eq!(doc.validate(), Err(BlankField { field }));
    };
    let mut doc = document();
    doc.id.clear();
    check_blank("@id", doc);
    let mut doc = document();
    doc.author = " \t".into();
    check_blank("author", doc);
    let mut doc = document();
    doc.timestamp.clear();
    check_blank("timestamp", doc);

    let mut document = document();
    document.statements.clear();
    assert_eq!(document.validate(), Err(MissingStatements));
}

#[test]
fn requires_statement_products_vulnerability_name_and_effective_timestamp() {
    let mut doc = document();
    for products in [None, Some(Vec::new())] {
        doc.statements[0].products = products;
        assert_eq!(doc.validate(), Err(statement_error(0, MissingProducts)));
    }

    doc.statements[0] = Statement::fixed(" ").with_product("pkg:generic/app@2");
    assert_eq!(
        doc.validate(),
        Err(statement_error(
            0,
            BlankField {
                field: "vulnerability.name"
            }
        ))
    );

    doc.statements[0] = statement();
    doc.statements[0].timestamp = Some(" \t".into());
    assert_eq!(
        doc.validate(),
        Err(statement_error(0, BlankField { field: "timestamp" }))
    );
}

#[test]
fn reports_the_statement_index_and_status_error_source() {
    let document = document().with_statement(
        Statement::affected("CVE-2021-45046", " ").with_product("pkg:generic/app@1"),
    );
    let error = document.validate().unwrap_err();
    assert_eq!(error, statement_error(1, MissingAction));
    assert_eq!(
        error.source().unwrap().to_string(),
        MissingAction.to_string()
    );
}

#[test]
fn reports_product_and_subcomponent_indices() {
    let document = document().with_statement(statement().with_product(
        Product::new("pkg:generic/other@1").with_subcomponent(Component::new(" \t")),
    ));
    let error = document.validate().unwrap_err();
    assert_eq!(
        error,
        InvalidProduct {
            statement_index: 1,
            index: 1,
            source: Box::new(InvalidSubcomponent { index: 0 }),
        },
    );
    let message = error.to_string();
    assert!(message.contains("statements[1].products[1]"));
    assert!(message.contains("subcomponents[0]"));
}

#[test]
fn current_documents_require_a_positive_numeric_revision() {
    let mut document = document();
    for revision in [Revision::Number(0), Revision::Text("1".into())] {
        document.version = revision;
        assert_eq!(document.validate(), Err(InvalidRevision));
    }
}

#[test]
fn legacy_documents_require_nonblank_text_revisions() {
    let mut document = document();
    document.context = Context::V0_0_1;
    for version in ["", " \t\n"] {
        document.version = Revision::Text(version.into());
        assert_eq!(document.validate(), Err(BlankField { field: "version" }));
    }
}

#[test]
fn current_documents_reject_legacy_fields() {
    let mut doc = document();
    doc.supplier = Some("Example".into());
    assert_eq!(doc.validate(), Err(LegacyField { field: "supplier" }));

    let mut doc = document();
    doc.statements[0].supplier = Some("Example".into());
    doc.statements[0].version = Some(0);
    assert_eq!(doc.validate(), Ok(()));

    let legacy_error = |field| Err(statement_error(0, LegacyField { field }));
    doc.statements[0].vuln_description = Some("Old description".into());
    assert_eq!(doc.validate(), legacy_error("vuln_description"));

    doc.statements[0] = statement();
    doc.statements[0].subcomponents = Some(Vec::new());
    assert_eq!(doc.validate(), legacy_error("subcomponents"));
}

#[test]
fn current_documents_require_structured_vulnerabilities_and_products() {
    let mut document = document();
    document.statements[0].vulnerability = Vulnerability::Id("CVE-2021-44228".into());
    assert_eq!(
        document.validate(),
        Err(statement_error(
            0,
            ExpectedObject {
                field: "vulnerability"
            }
        )),
    );

    document.statements[0] =
        Statement::fixed("CVE-2021-44228").with_product(Product::Id("pkg:generic/app@2".into()));
    assert_eq!(
        document.validate(),
        Err(InvalidProduct {
            statement_index: 0,
            index: 0,
            source: Box::new(ExpectedObject { field: "product" }),
        }),
    );
}

#[test]
fn legacy_documents_report_blank_statement_subcomponent_indices() {
    let mut document = document();
    document.context = Context::V0_0_2;
    document.statements[0].subcomponents =
        Some(vec!["pkg:generic/dependency@1".into(), " \t".into()]);
    assert_eq!(
        document.validate(),
        Err(statement_error(0, InvalidSubcomponent { index: 1 })),
    );
}
