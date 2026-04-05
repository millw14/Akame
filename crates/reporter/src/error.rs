//! Reporter-specific error helpers.
//!
//! ## Security Considerations
//! - Report errors do not include finding content to avoid leaking sensitive data.

use akame_core::error::AkameError;

pub fn report_error(msg: impl Into<String>) -> AkameError {
    AkameError::Report(msg.into())
}
