//! Error type.
//!
//! The original Python script signalled every failure with `SystemExit` raised
//! from deep inside library functions (`die()`). That made those functions
//! untestable and could abort the process halfway through a destructive API
//! call. Everything here returns a `Result` instead; only `main` decides the
//! process exit code.

use std::fmt;

pub type Result<T> = std::result::Result<T, Error>;

/// Program-wide error.
#[derive(Debug)]
pub enum Error {
    /// A message intended for the user. Printed without a backtrace.
    User(String),
    /// Something went wrong and the context explains it.
    Context {
        message: String,
        source: Option<Box<dyn std::error::Error + Send + Sync>>,
    },
    /// An HTTP failure status, mirroring Python's `HTTPError` so callers can
    /// branch on the status code. `body` is the response body only — request
    /// bodies and headers (account numbers, tokens, passwords) are never
    /// included, and the display truncates it like the Python original.
    Http {
        status: u16,
        url: String,
        body: String,
    },
}

impl Error {
    pub fn user(message: impl fmt::Display) -> Self {
        Error::User(message.to_string())
    }

    pub fn context(message: impl fmt::Display) -> Self {
        Error::Context {
            message: message.to_string(),
            source: None,
        }
    }

    pub fn with_source(
        message: impl fmt::Display,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Error::Context {
            message: message.to_string(),
            source: Some(Box::new(source)),
        }
    }

    /// True when the user asked for something impossible, as opposed to a
    /// runtime failure. Used to pick the exit code.
    pub fn is_user_error(&self) -> bool {
        matches!(self, Error::User(_))
    }

    /// The HTTP status code when this is an `Error::Http`.
    pub fn http_status(&self) -> Option<u16> {
        match self {
            Error::Http { status, .. } => Some(*status),
            _ => None,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::User(m) => write!(f, "{m}"),
            Error::Context {
                message,
                source: Some(s),
            } => write!(f, "{message}: {s}"),
            Error::Context {
                message,
                source: None,
            } => write!(f, "{message}"),
            Error::Http { status, url, body } => write!(
                f,
                "HTTP {status} for {url}: {}",
                body.chars().take(400).collect::<String>()
            ),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Context {
                source: Some(s), ..
            } => Some(s.as_ref()),
            _ => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::with_source("I/O error", e)
    }
}

impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        Error::with_source("invalid JSON", e)
    }
}

/// Convenience for building a `User` error.
#[macro_export]
macro_rules! user_err {
    ($($arg:tt)*) => { $crate::Error::user(format!($($arg)*)) };
}

/// Convenience for building a `Context` error.
#[macro_export]
macro_rules! ctx_err {
    ($($arg:tt)*) => { $crate::Error::context(format!($($arg)*)) };
}
