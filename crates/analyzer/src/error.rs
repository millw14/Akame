//! Analyzer-specific error types.
//!
//! ## Security Considerations
//! - Error messages include file paths relative to project root only.

use akame_core::error::AkameError;

/// Convert a walkdir error into an `AkameError`.
pub fn walkdir_error(e: walkdir::Error) -> AkameError {
    AkameError::Analysis(format!("directory traversal error: {e}"))
}
