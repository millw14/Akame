//! Unified error types for the Akame tool chain.
//!
//! ## Security Considerations
//! - Errors never expose internal file-system paths beyond the project root.
//! - No secrets or keys are included in error messages.

use thiserror::Error;

/// Top-level error type shared across all Akame crates.
#[derive(Debug, Error)]
pub enum AkameError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Parse error in {file}: {message}")]
    Parse { file: String, message: String },

    #[error("Configuration error: {0}")]
    Config(String),

    #[error("Analysis error: {0}")]
    Analysis(String),

    #[error("Fuzzer generation error: {0}")]
    FuzzerGen(String),

    #[error("Red-team simulation error: {0}")]
    Simulation(String),

    #[error("Infrastructure scan error: {0}")]
    InfraScan(String),

    #[error("Report generation error: {0}")]
    Report(String),

    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}

/// Convenience alias used throughout the crate ecosystem.
pub type AkameResult<T> = std::result::Result<T, AkameError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_display() {
        let err = AkameError::Config("missing field 'target'".into());
        assert_eq!(err.to_string(), "Configuration error: missing field 'target'");
    }

    #[test]
    fn io_error_converts() {
        let io_err = std::io::Error::new(std::io::ErrorKind::NotFound, "gone");
        let akame_err: AkameError = io_err.into();
        assert!(matches!(akame_err, AkameError::Io(_)));
    }
}
