//! # Durable-Nonce Pre-Signing Attack Simulator
//!
//! Models the attack vector where an adversary uses durable nonces to
//! pre-sign transactions that remain valid indefinitely, bypassing
//! traditional blockhash expiration.
//!
//! ## Attack Pattern (Drift-style)
//! 1. Attacker obtains multisig member signatures on a durable-nonce transaction.
//! 2. Transaction is held until conditions are favourable (governance change,
//!    price movement, etc.).
//! 3. Transaction is submitted after an arbitrary delay, catching defenders
//!    off-guard.
//!
//! ## Security Considerations
//! - Programs that accept `AdvanceNonceAccount` as the first instruction must
//!   implement additional time-bound or epoch-bound validity checks.
//! - Multisig signers should never sign durable-nonce transactions for
//!   privileged operations without on-chain expiry.

use std::path::Path;

use akame_core::error::AkameResult;
use akame_core::traits::Simulator;
use akame_core::{Finding, FindingCategory, Severity};

pub struct DurableNonceSimulator;

impl DurableNonceSimulator {
    pub fn new() -> Self {
        Self
    }
}

impl Default for DurableNonceSimulator {
    fn default() -> Self {
        Self::new()
    }
}

impl Simulator for DurableNonceSimulator {
    fn simulate(&self, project_root: &Path) -> AkameResult<Vec<Finding>> {
        let mut findings = Vec::new();

        // Check for any instruction that processes nonce-based transactions
        // without enforcing time/epoch bounds.
        let sources = collect_sources(project_root);
        for (path, content) in &sources {
            if content.contains("AdvanceNonceAccount") || content.contains("nonce") {
                if !content.contains("Clock") && !content.contains("epoch") {
                    findings.push(Finding {
                        id: format!("RT-DN-001-{path}"),
                        title: "Durable nonce used without time-bound check".into(),
                        description: format!(
                            "File `{path}` references durable nonces but does not \
                             check `Clock::get()` or enforce epoch-based expiry. An \
                             attacker could hold a pre-signed transaction indefinitely."
                        ),
                        severity: Severity::Critical,
                        category: FindingCategory::DurableNonce,
                        location: Some(path.clone()),
                        line_range: None,
                        remediation:
                            "Add a `Clock` sysvar check and enforce max-age for nonce-based \
                             transactions."
                                .into(),
                    });
                }
            }

            // Detect multisig + nonce combination without expiry
            if (content.contains("multisig") || content.contains("Multisig"))
                && (content.contains("nonce") || content.contains("Nonce"))
                && !content.contains("expir")
            {
                findings.push(Finding {
                    id: format!("RT-DN-002-{path}"),
                    title: "Multisig + durable nonce without expiration".into(),
                    description: format!(
                        "File `{path}` combines multisig governance with durable nonces \
                         but has no expiration mechanism. Pre-signed multisig transactions \
                         could be replayed at any future time."
                    ),
                    severity: Severity::Critical,
                    category: FindingCategory::DurableNonce,
                    location: Some(path.clone()),
                    line_range: None,
                    remediation:
                        "Implement an on-chain expiration timestamp or epoch check for \
                         all multisig + nonce transactions."
                            .into(),
                });
            }
        }

        Ok(findings)
    }

    fn name(&self) -> &str {
        "Durable Nonce Pre-Signing Simulator"
    }
}

pub(crate) fn collect_sources(root: &Path) -> Vec<(String, String)> {
    let mut result = Vec::new();
    for entry in walkdir::WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        if entry.path().extension().and_then(|e| e.to_str()) == Some("rs") {
            if let Ok(content) = std::fs::read_to_string(entry.path()) {
                result.push((entry.path().display().to_string(), content));
            }
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simulator_name() {
        let s = DurableNonceSimulator::new();
        assert_eq!(s.name(), "Durable Nonce Pre-Signing Simulator");
    }
}
