//! Red-team simulation error helpers.
//!
//! ## Security Considerations
//! - Simulation errors do not leak information about the target beyond file paths.

use akame_core::error::AkameError;

pub fn sim_error(msg: impl Into<String>) -> AkameError {
    AkameError::Simulation(msg.into())
}
