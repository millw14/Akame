//! Infrastructure-scanner-specific error helpers.
//!
//! ## Security Considerations
//! - Error messages do not include the content of suspected secrets.

use akame_core::error::AkameError;

pub fn scan_error(msg: impl Into<String>) -> AkameError {
    AkameError::InfraScan(msg.into())
}
