//! Runtime configuration for Akame.
//!
//! ## Security Considerations
//! - The config struct is validated on construction; invalid paths are rejected early.
//! - No secrets are stored in `AkameConfig`; keys live in the Solana wallet only.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

use crate::error::{AkameError, AkameResult};

/// Top-level configuration consumed by the CLI and library entry-points.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AkameConfig {
    /// Root directory of the Anchor/Solana project to audit.
    pub project_root: PathBuf,
    /// Optional path to an Anchor IDL JSON file.
    pub idl_path: Option<PathBuf>,
    /// Modules to run (empty = all).
    pub modules: Vec<AuditModule>,
    /// Maximum risk-score threshold; exceeding this fails the CLI with exit-code 1.
    pub fail_threshold: Option<u8>,
    /// Output directory for the generated report.
    pub output_dir: PathBuf,
}

/// Selectable audit modules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AuditModule {
    StaticAnalysis,
    Fuzzer,
    RedTeam,
    InfraScanner,
}

impl AkameConfig {
    /// Validate that the configuration is internally consistent.
    pub fn validate(&self) -> AkameResult<()> {
        if !self.project_root.exists() {
            return Err(AkameError::Config(format!(
                "project root does not exist: {}",
                self.project_root.display()
            )));
        }
        if let Some(ref idl) = self.idl_path {
            if !idl.exists() {
                return Err(AkameError::Config(format!(
                    "IDL path does not exist: {}",
                    idl.display()
                )));
            }
        }
        if let Some(t) = self.fail_threshold {
            if t > 100 {
                return Err(AkameError::Config(
                    "fail_threshold must be 0–100".into(),
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_config_passes() {
        let cfg = AkameConfig {
            project_root: PathBuf::from("."),
            idl_path: None,
            modules: vec![],
            fail_threshold: Some(80),
            output_dir: PathBuf::from("./output"),
        };
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn threshold_over_100_rejected() {
        let cfg = AkameConfig {
            project_root: PathBuf::from("."),
            idl_path: None,
            modules: vec![],
            fail_threshold: Some(101),
            output_dir: PathBuf::from("./output"),
        };
        assert!(cfg.validate().is_err());
    }
}
