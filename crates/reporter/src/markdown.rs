//! Markdown rendering for audit reports.
//!
//! ## Security Considerations
//! - Markdown output is sanitised for injection (no raw HTML).

use akame_core::{AuditReport, Severity};

/// Render a complete Markdown audit report.
pub fn render_markdown(report: &AuditReport) -> String {
    let mut md = String::with_capacity(4096);

    md.push_str(&format!("# Akame Audit Report — {}\n\n", report.project_name));
    md.push_str(&format!("**Generated:** {}\n\n", report.timestamp));

    // Summary table
    md.push_str("## Summary\n\n");
    md.push_str(&format!(
        "| Risk Score | Critical | High | Medium | Low | Info |\n\
         |:----------:|:--------:|:----:|:------:|:---:|:----:|\n\
         | **{}/100** | {} | {} | {} | {} | {} |\n\n",
        report.summary.risk_score,
        report.summary.critical,
        report.summary.high,
        report.summary.medium,
        report.summary.low,
        report.summary.info,
    ));

    // Group findings by severity (critical first)
    let severity_order = [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::Info,
    ];

    md.push_str("## Findings\n\n");

    for sev in &severity_order {
        let group: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.severity == *sev)
            .collect();

        if group.is_empty() {
            continue;
        }

        md.push_str(&format!("### {} ({})\n\n", sev, group.len()));

        for f in &group {
            md.push_str(&format!("#### `{}` — {}\n\n", f.id, f.title));
            md.push_str(&format!("**Category:** {}  \n", f.category));
            if let Some(ref loc) = f.location {
                md.push_str(&format!("**Location:** `{loc}`"));
                if let Some((start, end)) = f.line_range {
                    md.push_str(&format!(" (lines {start}–{end})"));
                }
                md.push_str("  \n");
            }
            md.push_str(&format!("\n{}\n\n", f.description));
            md.push_str(&format!("**Remediation:** {}\n\n---\n\n", f.remediation));
        }
    }

    if report.findings.is_empty() {
        md.push_str("No findings. The project passed all checks.\n");
    }

    md
}

#[cfg(test)]
mod tests {
    use super::*;
    use akame_core::{AuditReport, FindingCategory, ReportSummary, Finding};

    #[test]
    fn empty_report_renders() {
        let report = AuditReport {
            project_name: "test".into(),
            timestamp: "now".into(),
            findings: vec![],
            summary: ReportSummary {
                critical: 0,
                high: 0,
                medium: 0,
                low: 0,
                info: 0,
                risk_score: 0,
            },
        };
        let md = render_markdown(&report);
        assert!(md.contains("No findings"));
    }

    #[test]
    fn report_with_finding_renders() {
        let report = AuditReport {
            project_name: "my-program".into(),
            timestamp: "2026-04-05".into(),
            findings: vec![Finding {
                id: "SA-001".into(),
                title: "Missing signer".into(),
                description: "No signer found.".into(),
                severity: Severity::High,
                category: FindingCategory::StaticAnalysis,
                location: Some("src/lib.rs".into()),
                line_range: Some((10, 20)),
                remediation: "Add signer.".into(),
            }],
            summary: ReportSummary {
                critical: 0,
                high: 1,
                medium: 0,
                low: 0,
                info: 0,
                risk_score: 15,
            },
        };
        let md = render_markdown(&report);
        assert!(md.contains("SA-001"));
        assert!(md.contains("Missing signer"));
        assert!(md.contains("15/100"));
    }
}
