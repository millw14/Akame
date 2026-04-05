//! # akame-fuzzer-generator
//!
//! Intelligent fuzz-test generator that analyzes Anchor program source code,
//! extracts instruction signatures, and produces Trident-compatible fuzz
//! harnesses targeting near-100 % branch coverage.
//!
//! ## Security Considerations
//! - Generated fuzz tests execute in an isolated environment (LiteSVM / solana-program-test).
//! - The generator never executes the target program — it only produces source code.
//! - Edge-case inputs (max values, zero accounts, duplicate signers) are always included.

pub mod error;
pub mod generator;

use std::path::Path;

use akame_core::error::AkameResult;
use akame_core::traits::FuzzerGenerator;

/// Top-level fuzzer generator backed by AST introspection.
pub struct AkameFuzzerGenerator;

impl AkameFuzzerGenerator {
    pub fn new() -> Self {
        Self
    }
}

impl Default for AkameFuzzerGenerator {
    fn default() -> Self {
        Self::new()
    }
}

impl FuzzerGenerator for AkameFuzzerGenerator {
    fn generate(&self, project_root: &Path) -> AkameResult<Vec<String>> {
        generator::generate_fuzz_harnesses(project_root)
    }

    fn name(&self) -> &str {
        "Akame Fuzzer Generator"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generator_name() {
        let g = AkameFuzzerGenerator::new();
        assert_eq!(g.name(), "Akame Fuzzer Generator");
    }
}
