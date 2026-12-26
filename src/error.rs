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

    /// True when the causal chain contains a network/IO failure (reqwest or
    /// `std::io`). Used to decide whether an API failure is "this network
    /// blocks api.mullvad.net" rather than "your account is wrong".
    pub fn is_network(&self) -> bool {
        let mut src = std::error::Error::source(self);
        while let Some(s) = src {
            if s.downcast_ref::<reqwest::Error>().is_some()
                || s.downcast_ref::<std::io::Error>().is_some()
            {
                return true;
            }
            src = s.source();
        }
        false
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

/// `a: b: c` for a whole `source()` chain.
///
/// reqwest's own Display stops at "error sending request for url (…)", which
/// is the one part that says nothing; on a filtering network the answer is in
/// the last cause ("tcp connect error: Connection timed out", "SOCKS error:
/// credentials not accepted"). Secrets never reach this: callers pass a
/// message they built themselves and a reqwest/io error, neither of which
/// carries the password (it lives in the proxy URL's userinfo, which is not
/// part of these messages).
fn chain_of(mut cur: Option<&(dyn std::error::Error + 'static)>) -> String {
    let mut out = String::new();
    let mut depth = 0;
    while let Some(e) = cur {
        let text = e.to_string();
        if text.is_empty() {
            break;
        }
        if out.is_empty() {
            out.push_str(&text);
        } else if !out.contains(&text) {
            out.push_str(": ");
            out.push_str(&text);
        }
        depth += 1;
        if depth >= 8 {
            break;
        }
        cur = e.source();
    }
    out
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::User(m) => write!(f, "{m}"),
            Error::Context {
                message,
                source: Some(s),
            } => write!(f, "{message}: {}", chain_of(Some(s.as_ref()))),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct Cause(&'static str);
    impl fmt::Display for Cause {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(self.0)
        }
    }
    impl std::error::Error for Cause {}

    #[derive(Debug)]
    struct Wrapper(Cause);
    impl fmt::Display for Wrapper {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("error sending request for url (https://api.mullvad.net/app/v1/relays)")
        }
    }
    impl std::error::Error for Wrapper {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(&self.0)
        }
    }

    #[test]
    fn display_walks_the_whole_cause_chain() {
        // reqwest's own Display stops at "error sending request for url (…)";
        // the hop that matters is the innermost one.
        let e = Error::with_source(
            "request to https://api.mullvad.net/app/v1/relays failed",
            Wrapper(Cause(
                "tcp connect error: Connection timed out (os error 60)",
            )),
        );
        let s = e.to_string();
        assert!(s.starts_with("request to https://api.mullvad.net"));
        assert!(s.contains("error sending request for url"));
        assert!(s.contains("Connection timed out"), "chain lost: {s}");
    }

    #[test]
    fn display_does_not_repeat_a_cause_that_contains_its_parent() {
        // A wrapper whose text already contains the cause is printed once.
        // Same sentence at both levels: it must appear once, not twice.
        let e = Error::with_source(
            "outer",
            Wrapper(Cause(
                "error sending request for url (https://api.mullvad.net/app/v1/relays)",
            )),
        );
        assert_eq!(e.to_string().matches("error sending request").count(), 1);
    }
}
