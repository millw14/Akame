//! # Cross-Program Contagion Simulator
//!
//! Models attacks that propagate across programs via CPI (Cross-Program
//! Invocation), re-entrancy, or shared state.
//!
//! ## Attack Patterns
//! - Re-entrancy through CPI callbacks.
//! - Privilege escalation by invoking a trusted program from a malicious one.
//! - State corruption when multiple programs share accounts without proper guards.
//! - Unvalidated CPI return data.
//!
//! ## Security Considerations
//! - All CPI callers must verify the target program ID.
//! - Accounts passed across CPIs must be re-validated on the callee side.

use std::path::Path;

use akame_core::error::AkameResult;
use akame_core::traits::Simulator;
use akame_core::{Finding, FindingCategory, Severity};

pub struct CrossProgramSimulator;

impl CrossProgramSimulator {
    pub fn new() -> Self {
        Self
    }
}

impl Default for CrossProgramSimulator {
    fn default() -> Self {
        Self::new()
    }
}

impl Simulator for CrossProgramSimulator {
    fn simulate(&self, project_root: &Path) -> AkameResult<Vec<Finding>> {
        let mut findings = Vec::new();
        let sources = crate::durable_nonce::collect_sources(project_root);

        for (path, content) in &sources {
            // CPI without program ID validation
            if content.contains("invoke") || content.contains("invoke_signed") {
                if !content.contains("program_id") && !content.contains("Program<") {
                    findings.push(Finding {
                        id: format!("RT-XP-001-{path}"),
                        title: "CPI invoke without program ID check".into(),
                        description: format!(
                            "File `{path}` performs cross-program invocation without \
                             explicitly validating the target program ID."
                        ),
                        severity: Severity::Critical,
                        category: FindingCategory::CrossProgram,
                        location: Some(path.clone()),
                        line_range: None,
                        remediation:
                            "Validate that the program account's key matches the expected \
                             program ID before invoking."
                                .into(),
                    });
                }
            }

            // Potential re-entrancy via CPI
            if content.contains("invoke") && content.contains("mut") {
                if !content.contains("reentrancy") && !content.contains("ReentrancyGuard") {
                    findings.push(Finding {
                        id: format!("RT-XP-002-{path}"),
                        title: "Potential CPI re-entrancy".into(),
                        description: format!(
                            "File `{path}` performs CPI with mutable state but has \
                             no re-entrancy guard. A malicious callee could call back \
                             before state is finalized."
                        ),
                        severity: Severity::High,
                        category: FindingCategory::CrossProgram,
                        location: Some(path.clone()),
                        line_range: None,
                        remediation:
                            "Implement a re-entrancy guard flag or use the checks-effects-\
                             interactions pattern."
                                .into(),
                    });
                }
            }
        }

        Ok(findings)
    }

    fn name(&self) -> &str {
        "Cross-Program Contagion Simulator"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simulator_name() {
        let s = CrossProgramSimulator::new();
        assert_eq!(s.name(), "Cross-Program Contagion Simulator");
    }
}
