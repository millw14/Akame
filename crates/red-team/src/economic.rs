//! # Economic Attack Simulator
//!
//! Models economic exploitation vectors including fake collateral injection,
//! oracle price manipulation, flash-loan-style attacks, and token economic
//! imbalances.
//!
//! ## Attack Patterns
//! - Fake token mints posing as legitimate collateral.
//! - Oracle staleness / manipulation leading to incorrect valuations.
//! - Price impact exploits via thin liquidity pools.
//! - Excessive leverage or under-collateralised positions.
//!
//! ## Security Considerations
//! - Programs that accept SPL tokens must validate the mint address.
//! - Oracle feeds must be checked for staleness and confidence intervals.

use std::path::Path;

use akame_core::error::AkameResult;
use akame_core::traits::Simulator;
use akame_core::{Finding, FindingCategory, Severity};

pub struct EconomicSimulator;

impl EconomicSimulator {
    pub fn new() -> Self {
        Self
    }
}

impl Default for EconomicSimulator {
    fn default() -> Self {
        Self::new()
    }
}

impl Simulator for EconomicSimulator {
    fn simulate(&self, project_root: &Path) -> AkameResult<Vec<Finding>> {
        let mut findings = Vec::new();
        let sources = crate::durable_nonce::collect_sources(project_root);

        for (path, content) in &sources {
            // Token mint not validated
            if content.contains("token_account") || content.contains("TokenAccount") {
                if !content.contains("mint") || !content.contains("constraint") {
                    findings.push(Finding {
                        id: format!("RT-ECON-001-{path}"),
                        title: "Token account without mint validation".into(),
                        description: format!(
                            "File `{path}` references token accounts but may not \
                             validate the mint address, allowing fake collateral."
                        ),
                        severity: Severity::Critical,
                        category: FindingCategory::Economic,
                        location: Some(path.clone()),
                        line_range: None,
                        remediation:
                            "Add `constraint = token_account.mint == expected_mint.key()` \
                             to all token account validations."
                                .into(),
                    });
                }
            }

            // Oracle without staleness check
            if content.contains("oracle") || content.contains("price_feed")
                || content.contains("pyth")
            {
                if !content.contains("staleness")
                    && !content.contains("last_update")
                    && !content.contains("valid_slot")
                {
                    findings.push(Finding {
                        id: format!("RT-ECON-002-{path}"),
                        title: "Oracle feed without staleness check".into(),
                        description: format!(
                            "File `{path}` consumes oracle data without verifying \
                             freshness. Stale prices enable manipulation."
                        ),
                        severity: Severity::High,
                        category: FindingCategory::Economic,
                        location: Some(path.clone()),
                        line_range: None,
                        remediation:
                            "Verify oracle `last_update_slot` or `publish_time` is within \
                             an acceptable window."
                                .into(),
                    });
                }
            }
        }

        Ok(findings)
    }

    fn name(&self) -> &str {
        "Economic Attack Simulator"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simulator_name() {
        let s = EconomicSimulator::new();
        assert_eq!(s.name(), "Economic Attack Simulator");
    }
}
