//! Minimal levelled logger.
//!
//! Rules that this module exists to enforce:
//!   * no secret ever reaches the log (callers pass through [`redact`] when a
//!     value is user-supplied and might be a credential);
//!   * `--quiet` silences informational output but never warnings or errors;
//!   * the daemon can append to a file without buffering surprises.

use std::fmt::Display;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use std::sync::{Mutex, OnceLock};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Error = 0,
    Warn = 1,
    Info = 2,
    Debug = 3,
}

impl std::str::FromStr for Level {
    type Err = String;
    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "error" => Ok(Level::Error),
            "warn" | "warning" => Ok(Level::Warn),
            "info" => Ok(Level::Info),
            "debug" | "trace" => Ok(Level::Debug),
            other => Err(format!("unknown log level '{other}' (error|warn|info|debug)")),
        }
    }
}

struct Sink {
    level: Level,
    file: Mutex<Option<std::fs::File>>,
}

static SINK: OnceLock<Sink> = OnceLock::new();

/// Install the global logger. Idempotent: later calls are ignored.
pub fn init(level: Level, log_file: Option<&Path>) -> std::io::Result<()> {
    let file = match log_file {
        Some(path) => {
            if let Some(parent) = path.parent() {
                let _ = crate::util::fs::ensure_private_dir(parent);
            }
            Some(
                OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)?,
            )
        }
        None => None,
    };
    let _ = SINK.set(Sink { level, file: Mutex::new(file) });
    Ok(())
}

fn sink() -> Option<&'static Sink> {
    SINK.get()
}

pub fn enabled(level: Level) -> bool {
    sink().map(|s| level <= s.level).unwrap_or(true)
}

/// Write one already-formatted line.
pub fn emit(level: Level, line: &str) {
    let Some(s) = sink() else {
        // Before init: keep stdout/stderr behaviour sane.
        if level == Level::Error || level == Level::Warn {
            eprintln!("{line}");
        } else {
            println!("{line}");
        }
        return;
    };
    if level > s.level {
        return;
    }
    if let Ok(mut guard) = s.file.lock() {
        if let Some(f) = guard.as_mut() {
            let _ = writeln!(f, "{line}");
            let _ = f.flush();
            // A log file is a record, not a UI: mirror warnings to stderr only
            // when we are also a terminal-facing command.
            if level >= Level::Warn {
                eprintln!("{line}");
            }
            return;
        }
    }
    match level {
        Level::Error | Level::Warn => eprintln!("{line}"),
        _ => println!("{line}"),
    }
}

/// Replace a value with a fixed placeholder when it must never be printed.
pub fn redact(_value: &str) -> &'static str {
    "<redacted>"
}

/// Show only the first and last character of a credential.
pub fn mask(value: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    match chars.len() {
        0 => String::new(),
        n if n <= 4 => "*".repeat(n),
        n => format!("{}…{}", chars[0], chars[n - 1]),
    }
}

pub fn info(msg: impl Display) {
    emit(Level::Info, &msg.to_string());
}

pub fn ok(msg: impl Display) {
    emit(Level::Info, &format!("  ✓ {msg}"));
}

pub fn warn(msg: impl Display) {
    emit(Level::Warn, &format!("  ! {msg}"));
}

pub fn error(msg: impl Display) {
    emit(Level::Error, &format!("error: {msg}"));
}

pub fn debug(msg: impl Display) {
    emit(Level::Debug, &format!("[debug] {msg}"));
}

/// Section step marker, e.g. "▸ Mullvad: registering a device".
pub fn step(msg: impl Display) {
    emit(Level::Info, &format!("▸ {msg}"));
}

/// A plain line with no prefix (tables, blank separators).
pub fn line(msg: impl Display) {
    emit(Level::Info, &msg.to_string());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mask_keeps_only_the_edges() {
        assert_eq!(mask(""), "");
        assert_eq!(mask("abc"), "***");
        assert_eq!(mask("abcdefg"), "a…g");
        assert_eq!(redact("super-secret"), "<redacted>");
    }

    #[test]
    fn level_parsing_is_case_insensitive() {
        assert_eq!("WARN".parse::<Level>().unwrap(), Level::Warn);
        assert!("nope".parse::<Level>().is_err());
    }
}
