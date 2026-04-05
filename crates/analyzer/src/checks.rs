//! Security check suite run against parsed Rust ASTs.
//!
//! ## Security Considerations
//! - Each check is a pure function: `(file_path, &syn::File) -> Vec<Finding>`.
//! - New checks are added by implementing a function and registering it in
//!   [`run_all_checks`].
//! - False positives should be minimised but false negatives are unacceptable
//!   for critical-severity checks.

use akame_core::{Finding, FindingCategory, Severity};
use syn::{visit::Visit, ItemStruct};

/// Run every registered check against a single file's AST.
pub fn run_all_checks(file_path: &str, ast: &syn::File) -> Vec<Finding> {
    let mut findings = Vec::new();
    findings.extend(check_missing_signer(file_path, ast));
    findings.extend(check_unchecked_account(file_path, ast));
    findings
}

/// Detect `#[derive(Accounts)]` structs whose `Signer` fields lack proper
/// constraints, or that have no `Signer` field at all when they likely should.
fn check_missing_signer(file_path: &str, ast: &syn::File) -> Vec<Finding> {
    let mut visitor = SignerVisitor {
        file_path: file_path.to_string(),
        findings: Vec::new(),
    };
    syn::visit::visit_file(&mut visitor, ast);
    visitor.findings
}

struct SignerVisitor {
    file_path: String,
    findings: Vec<Finding>,
}

impl<'ast> Visit<'ast> for SignerVisitor {
    fn visit_item_struct(&mut self, node: &'ast ItemStruct) {
        let is_accounts_struct = node.attrs.iter().any(|attr| {
            attr.path()
                .segments
                .iter()
                .any(|seg| seg.ident == "derive")
                && attr
                    .meta
                    .require_list()
                    .ok()
                    .and_then(|list| {
                        Some(list.tokens.to_string().contains("Accounts"))
                    })
                    .unwrap_or(false)
        });

        if is_accounts_struct {
            let has_signer = node.fields.iter().any(|f| {
                let ty = quote::quote!(#f).to_string();
                ty.contains("Signer")
            });

            if !has_signer {
                self.findings.push(Finding {
                    id: format!("SA-001-{}", node.ident),
                    title: format!(
                        "Accounts struct `{}` has no Signer field",
                        node.ident
                    ),
                    description: format!(
                        "The `{}` struct derives `Accounts` but does not include a \
                         `Signer` typed field. Most instructions require at least one \
                         signer for authorization.",
                        node.ident
                    ),
                    severity: Severity::High,
                    category: FindingCategory::StaticAnalysis,
                    location: Some(self.file_path.clone()),
                    line_range: None,
                    remediation: "Add a `Signer<'info>` field with appropriate constraints."
                        .into(),
                });
            }
        }

        syn::visit::visit_item_struct(self, node);
    }
}

/// Detect use of `AccountInfo` (unchecked account) without explicit validation.
fn check_unchecked_account(file_path: &str, ast: &syn::File) -> Vec<Finding> {
    let mut visitor = UncheckedAccountVisitor {
        file_path: file_path.to_string(),
        findings: Vec::new(),
    };
    syn::visit::visit_file(&mut visitor, ast);
    visitor.findings
}

struct UncheckedAccountVisitor {
    file_path: String,
    findings: Vec<Finding>,
}

impl<'ast> Visit<'ast> for UncheckedAccountVisitor {
    fn visit_item_struct(&mut self, node: &'ast ItemStruct) {
        let is_accounts_struct = node.attrs.iter().any(|attr| {
            attr.path()
                .segments
                .iter()
                .any(|seg| seg.ident == "derive")
                && attr
                    .meta
                    .require_list()
                    .ok()
                    .and_then(|list| {
                        Some(list.tokens.to_string().contains("Accounts"))
                    })
                    .unwrap_or(false)
        });

        if is_accounts_struct {
            for field in &node.fields {
                let ty_str = quote::quote!(#field).to_string();
                if ty_str.contains("UncheckedAccount") || ty_str.contains("AccountInfo") {
                    let field_name = field
                        .ident
                        .as_ref()
                        .map(|i| i.to_string())
                        .unwrap_or_else(|| "unnamed".into());

                    let has_check_attr = field.attrs.iter().any(|a| {
                        let s = quote::quote!(#a).to_string();
                        s.contains("CHECK") || s.contains("check")
                    });

                    if !has_check_attr {
                        self.findings.push(Finding {
                            id: format!("SA-002-{}-{}", node.ident, field_name),
                            title: format!(
                                "Unchecked account `{field_name}` in `{}`",
                                node.ident
                            ),
                            description: format!(
                                "Field `{field_name}` uses `UncheckedAccount` / \
                                 `AccountInfo` without a `/// CHECK:` documentation \
                                 comment explaining why it is safe."
                            ),
                            severity: Severity::High,
                            category: FindingCategory::StaticAnalysis,
                            location: Some(self.file_path.clone()),
                            line_range: None,
                            remediation:
                                "Add a `/// CHECK: <reason>` doc comment or use a typed \
                                 account wrapper."
                                    .into(),
                        });
                    }
                }
            }
        }

        syn::visit::visit_item_struct(self, node);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_findings_on_empty_file() {
        let ast = syn::parse_file("").unwrap();
        let findings = run_all_checks("test.rs", &ast);
        assert!(findings.is_empty());
    }
}
