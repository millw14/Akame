//! Fuzzer-generator-specific error helpers.
//!
//! ## Security Considerations
//! - Errors in generation do not affect the target program.

use akame_core::error::AkameError;

pub fn gen_error(msg: impl Into<String>) -> AkameError {
    AkameError::FuzzerGen(msg.into())
}
