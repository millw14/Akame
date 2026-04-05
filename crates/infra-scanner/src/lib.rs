//! # akame-infra-scanner
//!
//! Scans Solana project infrastructure: Anchor.toml, deploy scripts,
//! RPC endpoint configuration, oracle settings, key management, and
//! permission models.
//!
//! ## Security Considerations
//! - The scanner is strictly read-only; no files are modified.
//! - Secrets detection uses pattern matching, not decryption.
//! - RPC endpoint checks verify TLS and known-safe providers.

pub mod error;
pub mod scanner;

use std::path::Path;

use akame_core::error::AkameResult;
use akame_core::traits::Scanner;
use akame_core::Finding;

/// Composite infrastructure scanner.
pub struct InfraScanner;

impl InfraScanner {
    pub fn new() -> Self {
        Self
    }
}

impl Default for InfraScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl Scanner for InfraScanner {
    fn scan(&self, project_root: &Path) -> AkameResult<Vec<Finding>> {
        let mut findings = Vec::new();
        findings.extend(scanner::check_anchor_toml(project_root)?);
        findings.extend(scanner::check_hardcoded_secrets(project_root)?);
        findings.extend(scanner::check_rpc_config(project_root)?);
        Ok(findings)
    }

    fn name(&self) -> &str {
        "Infrastructure Scanner"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scanner_name() {
        let s = InfraScanner::new();
        assert_eq!(s.name(), "Infrastructure Scanner");
    }
}
