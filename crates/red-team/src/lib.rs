//! # akame-red-team
//!
//! Adversarial red-team simulation engine. Contains four specialized
//! simulators that model real-world attack vectors observed in Solana
//! protocol exploits (e.g., the Drift $285M incident of April 2026).
//!
//! ## Security Considerations
//! - Simulations are read-only analysis passes — no transactions are submitted.
//! - Each simulator independently reports findings; they can be composed.
//! - Attack models are parameterized so defenders can tune assumptions.

pub mod cross_program;
pub mod durable_nonce;
pub mod economic;
pub mod error;
pub mod governance;

use std::path::Path;

use akame_core::error::AkameResult;
use akame_core::traits::Simulator;
use akame_core::Finding;

/// Composite simulator that runs all red-team modules.
pub struct RedTeamSuite {
    simulators: Vec<Box<dyn Simulator>>,
}

impl RedTeamSuite {
    /// Create a suite with all built-in simulators.
    pub fn full() -> Self {
        Self {
            simulators: vec![
                Box::new(durable_nonce::DurableNonceSimulator::new()),
                Box::new(governance::GovernanceSimulator::new()),
                Box::new(economic::EconomicSimulator::new()),
                Box::new(cross_program::CrossProgramSimulator::new()),
            ],
        }
    }
}

impl Simulator for RedTeamSuite {
    fn simulate(&self, project_root: &Path) -> AkameResult<Vec<Finding>> {
        let mut all = Vec::new();
        for sim in &self.simulators {
            log::info!("Running red-team simulator: {}", sim.name());
            all.extend(sim.simulate(project_root)?);
        }
        Ok(all)
    }

    fn name(&self) -> &str {
        "Red Team Suite"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suite_has_four_simulators() {
        let suite = RedTeamSuite::full();
        assert_eq!(suite.simulators.len(), 4);
    }
}
