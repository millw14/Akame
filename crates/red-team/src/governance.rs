//! # Governance Timelock Bypass Simulator
//!
//! Models attacks where governance mechanisms (multisig, DAOs, security
//! councils) are circumvented through social engineering, key compromise,
//! or timelock bypass.
//!
//! ## Attack Patterns
//! - Multisig members colluding or being individually compromised.
//! - Governance proposals that skip or shorten timelocks.
//! - Admin keys without proper timelock protection.
//! - Emergency functions that lack adequate safeguards.
//!
//! ## Security Considerations
//! - All admin/upgrade paths must have timelocks.
//! - Multisig thresholds should be checked against total member count.

use std::path::Path;

use akame_core::error::AkameResult;
use akame_core::traits::Simulator;
use akame_core::{Finding, FindingCategory, Severity};

pub struct GovernanceSimulator;

impl GovernanceSimulator {
    pub fn new() -> Self {
        Self
    }
}

impl Default for GovernanceSimulator {
    fn default() -> Self {
        Self::new()
    }
}

impl Simulator for GovernanceSimulator {
    fn simulate(&self, project_root: &Path) -> AkameResult<Vec<Finding>> {
        let mut findings = Vec::new();
        let sources = crate::durable_nonce::collect_sources(project_root);

        for (path, content) in &sources {
            // Admin/authority without timelock
            if (content.contains("admin") || content.contains("authority")
                || content.contains("upgrade"))
                && content.contains("set_authority")
                && !content.contains("timelock")
                && !content.contains("delay")
            {
                findings.push(Finding {
                    id: format!("RT-GOV-001-{path}"),
                    title: "Admin authority change without timelock".into(),
                    description: format!(
                        "File `{path}` allows authority changes via `set_authority` \
                         without a timelock or delay mechanism. A compromised admin \
                         key can instantly take over."
                    ),
                    severity: Severity::Critical,
                    category: FindingCategory::Governance,
                    location: Some(path.clone()),
                    line_range: None,
                    remediation:
                        "Introduce a two-step authority transfer with a timelock period."
                            .into(),
                });
            }

            // Emergency/pause without multisig
            if (content.contains("emergency") || content.contains("pause")
                || content.contains("freeze"))
                && !content.contains("multisig")
                && !content.contains("threshold")
            {
                findings.push(Finding {
                    id: format!("RT-GOV-002-{path}"),
                    title: "Emergency function without multisig".into(),
                    description: format!(
                        "File `{path}` has emergency/pause/freeze functionality \
                         controlled by a single key rather than a multisig."
                    ),
                    severity: Severity::High,
                    category: FindingCategory::Governance,
                    location: Some(path.clone()),
                    line_range: None,
                    remediation:
                        "Require multisig approval for emergency actions."
                            .into(),
                });
            }
        }

        Ok(findings)
    }

    fn name(&self) -> &str {
        "Governance Timelock Bypass Simulator"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simulator_name() {
        let s = GovernanceSimulator::new();
        assert_eq!(s.name(), "Governance Timelock Bypass Simulator");
    }
}
