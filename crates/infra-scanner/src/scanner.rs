//! Concrete infrastructure scanning checks.
//!
//! ## Security Considerations
//! - Secret patterns are matched but their values are never logged or reported.
//! - RPC endpoints are checked for HTTPS; plain HTTP is flagged.

use std::path::Path;

use akame_core::error::AkameResult;
use akame_core::{Finding, FindingCategory, Severity};
use regex::Regex;
use walkdir::WalkDir;

/// Check the Anchor.toml for insecure settings.
pub fn check_anchor_toml(project_root: &Path) -> AkameResult<Vec<Finding>> {
    let mut findings = Vec::new();
    let anchor_path = project_root.join("Anchor.toml");

    if !anchor_path.exists() {
        findings.push(Finding {
            id: "INFRA-001".into(),
            title: "Missing Anchor.toml".into(),
            description: "No Anchor.toml found at project root.".into(),
            severity: Severity::Medium,
            category: FindingCategory::Configuration,
            location: None,
            line_range: None,
            remediation: "Ensure the project has a valid Anchor.toml.".into(),
        });
        return Ok(findings);
    }

    let content = std::fs::read_to_string(&anchor_path)?;

    if content.contains("cluster = \"Mainnet\"") || content.contains("cluster = \"mainnet\"") {
        if !content.contains("wallet =") {
            findings.push(Finding {
                id: "INFRA-002".into(),
                title: "Mainnet cluster without explicit wallet".into(),
                description: "Anchor.toml targets mainnet but has no wallet configured."
                    .into(),
                severity: Severity::High,
                category: FindingCategory::Configuration,
                location: Some(anchor_path.display().to_string()),
                line_range: None,
                remediation: "Specify a wallet path in Anchor.toml for mainnet deploys."
                    .into(),
            });
        }
    }

    Ok(findings)
}

/// Scan source and config files for hardcoded secrets.
pub fn check_hardcoded_secrets(project_root: &Path) -> AkameResult<Vec<Finding>> {
    let mut findings = Vec::new();

    let secret_patterns = [
        (r#"(?i)(private[_-]?key|secret[_-]?key)\s*[:=]\s*["'][A-Za-z0-9+/=]{32,}["']"#,
         "Hardcoded private/secret key detected"),
        (r#"(?i)(password|passwd|pwd)\s*[:=]\s*["'].+["']"#,
         "Hardcoded password detected"),
    ];

    let compiled: Vec<(Regex, &str)> = secret_patterns
        .iter()
        .filter_map(|(pat, msg)| Regex::new(pat).ok().map(|r| (r, *msg)))
        .collect();

    for entry in WalkDir::new(project_root)
        .follow_links(false)
        .max_depth(5)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let ext = entry
            .path()
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("");
        if !matches!(ext, "rs" | "toml" | "json" | "yaml" | "yml" | "env" | "sh" | "ts" | "js") {
            continue;
        }

        if let Ok(content) = std::fs::read_to_string(entry.path()) {
            for (re, msg) in &compiled {
                if re.is_match(&content) {
                    findings.push(Finding {
                        id: format!("INFRA-SEC-{}", entry.path().display()),
                        title: msg.to_string(),
                        description: format!(
                            "Potential secret found in `{}`. The value is NOT logged.",
                            entry.path().display()
                        ),
                        severity: Severity::Critical,
                        category: FindingCategory::Infrastructure,
                        location: Some(entry.path().display().to_string()),
                        line_range: None,
                        remediation:
                            "Move secrets to environment variables or a vault. Never commit \
                             them to source control."
                                .into(),
                    });
                }
            }
        }
    }

    Ok(findings)
}

/// Check RPC endpoint configuration for insecure settings.
pub fn check_rpc_config(project_root: &Path) -> AkameResult<Vec<Finding>> {
    let mut findings = Vec::new();

    let anchor_path = project_root.join("Anchor.toml");
    if let Ok(content) = std::fs::read_to_string(anchor_path) {
        if let Some(url_match) = Regex::new(r#"url\s*=\s*"(http://[^"]+)""#)
            .ok()
            .and_then(|re| re.captures(&content))
        {
            findings.push(Finding {
                id: "INFRA-RPC-001".into(),
                title: "RPC endpoint uses plain HTTP".into(),
                description: format!(
                    "The RPC URL `{}` uses unencrypted HTTP. Data in transit \
                     (including transaction signatures) can be intercepted.",
                    &url_match[1]
                ),
                severity: Severity::High,
                category: FindingCategory::Infrastructure,
                location: Some("Anchor.toml".into()),
                line_range: None,
                remediation: "Use an HTTPS RPC endpoint.".into(),
            });
        }
    }

    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_anchor_toml_finding() {
        let dir = tempfile::tempdir().unwrap();
        let findings = check_anchor_toml(dir.path()).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, "INFRA-001");
    }
}
