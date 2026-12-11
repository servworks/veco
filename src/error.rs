//! Error types and HTTP/CLI status mapping for veco.

use thiserror::Error;

/// Unified result alias for veco operations.
pub type Result<T> = std::result::Result<T, VecoError>;

/// Top-level error type across all veco subsystems.
#[derive(Debug, Error)]
pub enum VecoError {
    /// Path failed namespace or repository validation.
    #[error("invalid path: {0}")]
    InvalidPath(String),

    /// Caller supplied malformed input or unsupported arguments.
    #[error("invalid input: {0}")]
    InvalidInput(String),

    /// Missing or invalid authentication credentials.
    #[error("unauthorized: {0}")]
    Unauthorized(String),

    /// Authenticated principal lacks permission for the requested action.
    #[error("forbidden: {0}")]
    Forbidden(String),

    /// Target resource does not exist.
    #[error("not found: {0}")]
    NotFound(String),

    /// Operation conflicts with existing state or concurrent update.
    #[error("conflict: {0}")]
    Conflict(String),

    /// Target repository is archived and read-only.
    #[error("locked: {0}")]
    Locked(String),

    /// Caller exceeded an active rate or concurrency limit.
    #[error("too many requests: {0}")]
    TooManyRequests(String),

    /// Server capacity is temporarily saturated.
    #[error("service unavailable: {0}")]
    ServiceUnavailable(String),

    /// Git subsystem error.
    #[error("git error: {0}")]
    Git(String),

    /// Radicle subsystem error.
    #[error("radicle error: {0}")]
    Radicle(String),

    /// Unexpected internal error.
    #[error("internal error: {0}")]
    Internal(String),

    /// Underlying filesystem I/O failure.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization or deserialization failure.
    #[error("json error: {0}")]
    SerdeJson(#[from] serde_json::Error),

    /// TOML deserialization failure.
    #[error("toml parse error: {0}")]
    TomlDe(#[from] toml::de::Error),

    /// TOML serialization failure.
    #[error("toml serialize error: {0}")]
    TomlSer(#[from] toml::ser::Error),
}

impl VecoError {
    /// Maps this error to an HTTP status code.
    pub fn http_status(&self) -> u16 {
        match self {
            Self::InvalidPath(_) | Self::InvalidInput(_) | Self::TomlDe(_) => 400,
            Self::Unauthorized(_) => 401,
            Self::Forbidden(_) => 403,
            Self::NotFound(_) => 404,
            Self::Conflict(_) => 409,
            Self::Locked(_) => 423,
            Self::TooManyRequests(_) => 429,
            Self::ServiceUnavailable(_) => 503,
            Self::Git(_)
            | Self::Radicle(_)
            | Self::Internal(_)
            | Self::Io(_)
            | Self::SerdeJson(_)
            | Self::TomlSer(_) => 500,
        }
    }

    /// Maps this error to a CLI exit code.
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::InvalidPath(_) | Self::InvalidInput(_) | Self::TomlDe(_) => 2,
            Self::Unauthorized(_) => 3,
            Self::Forbidden(_) => 4,
            Self::NotFound(_) => 5,
            Self::Conflict(_) => 6,
            Self::Locked(_) => 7,
            Self::TooManyRequests(_) | Self::ServiceUnavailable(_) => 8,
            Self::Git(_)
            | Self::Radicle(_)
            | Self::Internal(_)
            | Self::Io(_)
            | Self::SerdeJson(_)
            | Self::TomlSer(_) => 1,
        }
    }

    /// Returns a stable machine-readable error code string.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidPath(_) => "invalid_path",
            Self::InvalidInput(_) => "invalid_input",
            Self::Unauthorized(_) => "unauthorized",
            Self::Forbidden(_) => "forbidden",
            Self::NotFound(_) => "not_found",
            Self::Conflict(_) => "conflict",
            Self::Locked(_) => "locked",
            Self::TooManyRequests(_) => "too_many_requests",
            Self::ServiceUnavailable(_) => "service_unavailable",
            Self::Git(_) => "git_error",
            Self::Radicle(_) => "radicle_error",
            Self::Internal(_) => "internal_error",
            Self::Io(_) => "io_error",
            Self::SerdeJson(_) => "json_error",
            Self::TomlDe(_) | Self::TomlSer(_) => "toml_error",
        }
    }
}
