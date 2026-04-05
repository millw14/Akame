//! # akame-reporter
//!
//! Generates human-readable Markdown and machine-readable JSON audit reports
//! from the aggregated findings of all Akame analysis modules.
//!
//! ## Security Considerations
//! - Reports never include raw secret values, even if detected by the infra scanner.
//! - Risk scores are capped at 100 and deterministically computed.

pub mod error;
pub mod markdown;

use akame_core::error::AkameResult;
use akame_core::traits::Reporter;
use akame_core::{AuditReport, Finding, ReportSummary, Severity};

/// Markdown report generator.
pub struct MarkdownReporter;

impl MarkdownReporter {
    pub fn new() -> Self {
        Self
    }
}

impl Default for MarkdownReporter {
    fn default() -> Self {
        Self::new()
    }
}

impl Reporter for MarkdownReporter {
    fn generate_report(
        &self,
        project_name: &str,
        findings: Vec<Finding>,
    ) -> AkameResult<AuditReport> {
        let summary = compute_summary(&findings);
        let timestamp = chrono_free_timestamp();

        Ok(AuditReport {
            project_name: project_name.to_string(),
            timestamp,
            findings,
            summary,
        })
    }

    fn render(&self, report: &AuditReport) -> AkameResult<String> {
        Ok(markdown::render_markdown(report))
    }

    fn name(&self) -> &str {
        "Markdown Reporter"
    }
}

/// JSON report generator (same data, different output format).
pub struct JsonReporter;

impl JsonReporter {
    pub fn new() -> Self {
        Self
    }
}

impl Default for JsonReporter {
    fn default() -> Self {
        Self::new()
    }
}

impl Reporter for JsonReporter {
    fn generate_report(
        &self,
        project_name: &str,
        findings: Vec<Finding>,
    ) -> AkameResult<AuditReport> {
        let summary = compute_summary(&findings);
        let timestamp = chrono_free_timestamp();

        Ok(AuditReport {
            project_name: project_name.to_string(),
            timestamp,
            findings,
            summary,
        })
    }

    fn render(&self, report: &AuditReport) -> AkameResult<String> {
        serde_json::to_string_pretty(report).map_err(Into::into)
    }

    fn name(&self) -> &str {
        "JSON Reporter"
    }
}

fn compute_summary(findings: &[Finding]) -> ReportSummary {
    let critical = findings.iter().filter(|f| f.severity == Severity::Critical).count();
    let high = findings.iter().filter(|f| f.severity == Severity::High).count();
    let medium = findings.iter().filter(|f| f.severity == Severity::Medium).count();
    let low = findings.iter().filter(|f| f.severity == Severity::Low).count();
    let info = findings.iter().filter(|f| f.severity == Severity::Info).count();

    // Weighted risk score: Critical=25, High=15, Medium=8, Low=3, Info=1
    let raw: usize = critical * 25 + high * 15 + medium * 8 + low * 3 + info;
    let risk_score = std::cmp::min(raw, 100) as u8;

    ReportSummary {
        critical,
        high,
        medium,
        low,
        info,
        risk_score,
    }
}

/// Timestamp without pulling in the chrono crate. Uses `SystemTime`.
fn chrono_free_timestamp() -> String {
    use std::time::SystemTime;
    let duration = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default();
    format!("unix:{}", duration.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use akame_core::FindingCategory;

    fn sample_findings() -> Vec<Finding> {
        vec![
            Finding {
                id: "T-001".into(),
                title: "Test critical".into(),
                description: String::new(),
                severity: Severity::Critical,
                category: FindingCategory::StaticAnalysis,
                location: None,
                line_range: None,
                remediation: String::new(),
            },
            Finding {
                id: "T-002".into(),
                title: "Test low".into(),
                description: String::new(),
                severity: Severity::Low,
                category: FindingCategory::Infrastructure,
                location: None,
                line_range: None,
                remediation: String::new(),
            },
        ]
    }

    #[test]
    fn summary_counts() {
        let s = compute_summary(&sample_findings());
        assert_eq!(s.critical, 1);
        assert_eq!(s.low, 1);
        assert_eq!(s.risk_score, 28); // 25 + 3
    }

    #[test]
    fn risk_score_capped() {
        let many: Vec<Finding> = (0..20)
            .map(|i| Finding {
                id: format!("C-{i}"),
                title: String::new(),
                description: String::new(),
                severity: Severity::Critical,
                category: FindingCategory::StaticAnalysis,
                location: None,
                line_range: None,
                remediation: String::new(),
            })
            .collect();
        let s = compute_summary(&many);
        assert_eq!(s.risk_score, 100);
    }
}
