//! Timestamp helpers. One place, so profile headers and backup names agree.

use chrono::{Local, SecondsFormat, Utc};

/// `20260101-000000`, used for backup suffixes.
pub fn stamp_compact() -> String {
    Local::now().format("%Y%m%d-%H%M%S").to_string()
}

/// `2026-01-01 00:00:00`, used in profile headers.
pub fn stamp_human() -> String {
    Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

/// RFC 3339 in UTC, used in the state file.
pub fn now_rfc3339() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_stamp_shape() {
        let s = stamp_compact();
        assert_eq!(s.len(), 15, "{s}");
        assert_eq!(&s[8..9], "-");
    }

    #[test]
    fn rfc3339_is_utc() {
        assert!(now_rfc3339().ends_with('Z'));
    }
}
