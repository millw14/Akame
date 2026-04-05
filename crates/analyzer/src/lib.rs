//! # akame-analyzer
//!
//! Static and semantic analysis of Anchor/Solana programs. Parses Rust source
//! files via `syn`, inspects account structs for missing constraints, detects
//! common vulnerability patterns, and reports findings through the core
//! [`Analyzer`] trait.
//!
//! ## Security Considerations
//! - The analyzer operates read-only on the target project — no files are modified.
//! - Parsing failures are reported as findings, never silently swallowed.
//! - The check suite is extensible; new checks are registered in [`checks`].

pub mod checks;
pub mod error;
pub mod parser;

use std::path::Path;

use akame_core::error::AkameResult;
use akame_core::traits::Analyzer;
use akame_core::Finding;

/// Primary analyzer that composes parsing + all registered security checks.
pub struct AnchorAnalyzer;

impl AnchorAnalyzer {
    pub fn new() -> Self {
        Self
    }
}

impl Default for AnchorAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl Analyzer for AnchorAnalyzer {
    fn analyze(&self, project_root: &Path) -> AkameResult<Vec<Finding>> {
        let source_files = parser::collect_rust_sources(project_root)?;
        let mut findings = Vec::new();

        for path in &source_files {
            let source = std::fs::read_to_string(path).map_err(|e| {
                akame_core::AkameError::Parse {
                    file: path.clone(),
                    message: e.to_string(),
                }
            })?;

            match syn::parse_file(&source) {
                Ok(ast) => {
                    findings.extend(checks::run_all_checks(path, &ast));
                }
                Err(e) => {
                    findings.push(Finding {
                        id: format!("PARSE-ERR-{}", path),
                        title: "Failed to parse Rust source".into(),
                        description: format!("syn parse error: {e}"),
                        severity: akame_core::Severity::Medium,
                        category: akame_core::FindingCategory::StaticAnalysis,
                        location: Some(path.clone()),
                        line_range: None,
                        remediation: "Fix syntax errors in the source file.".into(),
                    });
                }
            }
        }

        Ok(findings)
    }

    fn name(&self) -> &str {
        "Anchor Static Analyzer"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn analyzer_name() {
        let a = AnchorAnalyzer::new();
        assert_eq!(a.name(), "Anchor Static Analyzer");
    }
}
