//! # akame-core
//!
//! Shared types, traits, error enums, and configuration for the Akame
//! adversarial AI red-team auditor. Every other crate in the workspace depends
//! on `akame-core` for common abstractions.
//!
//! ## Security Considerations
//! - All severity and finding types are exhaustive enums to prevent invalid states.
//! - Configuration is validated at construction time — no partial/invalid configs.
//! - Traits enforce `Result`-based return types; panics are forbidden in implementations.

pub mod config;
pub mod error;
pub mod traits;

pub use config::AkameConfig;
pub use error::AkameError;
pub use traits::*;

use serde::{Deserialize, Serialize};

/// Severity of an audit finding, ordered from informational to critical.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Info => write!(f, "INFO"),
            Self::Low => write!(f, "LOW"),
            Self::Medium => write!(f, "MEDIUM"),
            Self::High => write!(f, "HIGH"),
            Self::Critical => write!(f, "CRITICAL"),
        }
    }
}

/// A single finding produced by any analysis or simulation pass.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub title: String,
    pub description: String,
    pub severity: Severity,
    pub category: FindingCategory,
    /// File path relative to the project root (if applicable).
    pub location: Option<String>,
    /// Line range within the file `(start, end)`.
    pub line_range: Option<(usize, usize)>,
    /// Suggested remediation steps.
    pub remediation: String,
}

/// Broad categories that map to Akame's analysis modules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FindingCategory {
    StaticAnalysis,
    FuzzCoverage,
    DurableNonce,
    Governance,
    Economic,
    CrossProgram,
    Infrastructure,
    Configuration,
}

impl std::fmt::Display for FindingCategory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::StaticAnalysis => write!(f, "Static Analysis"),
            Self::FuzzCoverage => write!(f, "Fuzz Coverage"),
            Self::DurableNonce => write!(f, "Durable Nonce"),
            Self::Governance => write!(f, "Governance"),
            Self::Economic => write!(f, "Economic"),
            Self::CrossProgram => write!(f, "Cross-Program"),
            Self::Infrastructure => write!(f, "Infrastructure"),
            Self::Configuration => write!(f, "Configuration"),
        }
    }
}

/// Aggregated audit report returned by the reporter.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditReport {
    pub project_name: String,
    pub timestamp: String,
    pub findings: Vec<Finding>,
    pub summary: ReportSummary,
}

/// High-level counts per severity, plus overall risk score.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportSummary {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub info: usize,
    /// Composite risk score 0–100 (higher = riskier).
    pub risk_score: u8,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_ordering() {
        assert!(Severity::Info < Severity::Low);
        assert!(Severity::Low < Severity::Medium);
        assert!(Severity::Medium < Severity::High);
        assert!(Severity::High < Severity::Critical);
    }

    #[test]
    fn finding_serialization_roundtrip() {
        let finding = Finding {
            id: "TEST-001".into(),
            title: "Missing signer check".into(),
            description: "The instruction handler does not verify the signer.".into(),
            severity: Severity::Critical,
            category: FindingCategory::StaticAnalysis,
            location: Some("programs/example/src/lib.rs".into()),
            line_range: Some((42, 50)),
            remediation: "Add a Signer constraint to the account.".into(),
        };
        let json = serde_json::to_string(&finding).expect("serialize");
        let back: Finding = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back.id, "TEST-001");
        assert_eq!(back.severity, Severity::Critical);
    }
}
