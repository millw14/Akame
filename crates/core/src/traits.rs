//! Core traits that each Akame module must implement.
//!
//! ## Security Considerations
//! - All trait methods return `AkameResult` — implementations must never panic.
//! - Findings are append-only during a run; mutation of prior findings is disallowed.

use std::path::Path;

use crate::error::AkameResult;
use crate::{AuditReport, Finding};

/// Trait for static / semantic analyzers.
pub trait Analyzer: Send + Sync {
    /// Run analysis on the project rooted at `project_root` and return findings.
    fn analyze(&self, project_root: &Path) -> AkameResult<Vec<Finding>>;

    /// Human-readable name shown in reports.
    fn name(&self) -> &str;
}

/// Trait for intelligent fuzz-test generators.
pub trait FuzzerGenerator: Send + Sync {
    /// Generate fuzz harnesses targeting the program at `project_root`.
    /// Returns the list of generated file paths.
    fn generate(&self, project_root: &Path) -> AkameResult<Vec<String>>;

    fn name(&self) -> &str;
}

/// Trait for adversarial red-team simulators.
pub trait Simulator: Send + Sync {
    /// Execute the simulation and return any findings.
    fn simulate(&self, project_root: &Path) -> AkameResult<Vec<Finding>>;

    fn name(&self) -> &str;
}

/// Trait for infrastructure scanners.
pub trait Scanner: Send + Sync {
    /// Scan configuration files, deploy scripts, etc.
    fn scan(&self, project_root: &Path) -> AkameResult<Vec<Finding>>;

    fn name(&self) -> &str;
}

/// Trait for report generators.
pub trait Reporter: Send + Sync {
    /// Produce a final report from collected findings.
    fn generate_report(
        &self,
        project_name: &str,
        findings: Vec<Finding>,
    ) -> AkameResult<AuditReport>;

    /// Render the report to a string (Markdown, JSON, etc.).
    fn render(&self, report: &AuditReport) -> AkameResult<String>;

    fn name(&self) -> &str;
}
