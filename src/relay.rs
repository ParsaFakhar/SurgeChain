//! Mullvad relay selection — port of Python `pick_relay`.
//!
//! Semantics preserved exactly:
//! * only `active` relays are candidates;
//! * an exact hostname match (case-insensitive) wins;
//! * a location code (`no-osl`, shape `[a-z]{2}-[a-z]{2,4}`) matches the
//!   location exactly, falling back to the country prefix (`no-`);
//! * otherwise `Country[/Region[/City]]` names are resolved through the same
//!   country table as NodeMaven; the LAST path component is tried first
//!   (city), then earlier ones (region), then the whole country, then any
//!   relay — with the same warning lines as Python;
//! * an empty pool falls back to all active relays;
//! * weighted random choice with `max(1, weight)` (default 100).
//!
//! Rotation (slice 44): `pick_relay_avoiding` additionally excludes the
//! hostname currently in use, widening to the same country when the wanted
//! location has no other active relay; `pick_relay` is the no-avoidance
//! wrapper setup uses.
//!
//! Deliberate differences (CHANGELOG): errors are `Result`, not `die()`
//! (audit A13); the RNG is injected so selection is deterministically
//! testable; a whitespace-only `want` is a user error (Python raised
//! `IndexError` from `parts[0]`).

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use rand_core::RngCore;

use crate::mullvad::{parse_relay_list, Relay, RelayList};
use crate::nodemaven::{resolve_country, slug};
use crate::util::fs;
use crate::{log, Error, Result};

/// Pick one relay. `want`: `None`/`any`/`auto`/`*`, a hostname, a location
/// code, or a `Country[/Region[/City]]` name.
pub fn pick_relay(data: &RelayList, want: Option<&str>, rng: &mut dyn RngCore) -> Result<Relay> {
    pick_relay_avoiding(data, want, rng, None)
}

/// Rotation-aware pick: `avoid` is the hostname currently in use, so a bare
/// `relay` lands on ANOTHER server (field demand 2026-12-28: "rotating on
/// Norway/Oslo on another server"). An explicit hostname request wins over
/// avoidance — the user asked for that exact server. When the wanted pool
/// holds only the avoided relay, the search widens to the same COUNTRY; a
/// country with no other active relay keeps the current one (rotation is
/// impossible, said loudly instead of silently re-picking it).
pub fn pick_relay_avoiding(
    data: &RelayList,
    want: Option<&str>,
    rng: &mut dyn RngCore,
    avoid: Option<&str>,
) -> Result<Relay> {
    let relays: Vec<&Relay> = data.wireguard.relays.iter().filter(|r| r.active).collect();
    if relays.is_empty() {
        return Err(Error::user("Mullvad returned no active WireGuard relays"));
    }

    let want_raw = want.unwrap_or("");
    let mut pool: Vec<&Relay> = Vec::new();
    let mut explicit_host = false;
    let use_all =
        want_raw.is_empty() || matches!(want_raw.to_lowercase().as_str(), "any" | "auto" | "*");
    if !use_all {
        let needle = want_raw.trim();
        let exact: Vec<&Relay> = relays
            .iter()
            .copied()
            .filter(|r| r.hostname.eq_ignore_ascii_case(needle))
            .collect();
        if !exact.is_empty() {
            pool = exact;
            explicit_host = true;
        } else if looks_like_location_code(needle) {
            let lower = needle.to_lowercase();
            pool = relays
                .iter()
                .copied()
                .filter(|r| r.location.to_lowercase() == lower)
                .collect();
            if pool.is_empty() {
                let prefix = format!("{}-", &lower[..2]);
                pool = relays
                    .iter()
                    .copied()
                    .filter(|r| r.location.to_lowercase().starts_with(&prefix))
                    .collect();
            }
        } else {
            pool = select_by_name(&relays, data, needle)?;
        }
    }
    if use_all || pool.is_empty() {
        pool = relays.clone();
    }

    if let Some(avoid) = avoid.map(str::trim).filter(|a| !a.is_empty()) {
        if !explicit_host {
            let kept: Vec<&Relay> = pool
                .iter()
                .copied()
                .filter(|r| !r.hostname.eq_ignore_ascii_case(avoid))
                .collect();
            if kept.is_empty() {
                // The pool is exactly the avoided relay: widen to its country.
                let loc = pool[0].location.to_lowercase();
                let country: Vec<&Relay> = match loc.split_once('-') {
                    Some((cc, _)) => {
                        let prefix = format!("{cc}-");
                        relays
                            .iter()
                            .copied()
                            .filter(|r| {
                                r.location.to_lowercase().starts_with(&prefix)
                                    && !r.hostname.eq_ignore_ascii_case(avoid)
                            })
                            .collect()
                    }
                    None => Vec::new(),
                };
                if country.is_empty() {
                    log::warn(format!(
                        "Mullvad has no other active relay in {loc} or its country; keeping {avoid}"
                    ));
                } else {
                    log::warn(format!(
                        "{avoid} is the only active relay in {loc}; picking another server in the same country"
                    ));
                    pool = country;
                }
            } else {
                pool = kept;
            }
        }
    }

    let weights: Vec<u64> = pool
        .iter()
        .map(|r| r.weight.unwrap_or(100).max(1))
        .collect();
    let idx = weighted_index(&weights, rng);
    Ok(pool[idx].clone())
}

/// Python `re.fullmatch(r"[a-z]{2}-[a-z]{2,4}", needle.lower())`.
fn looks_like_location_code(s: &str) -> bool {
    let lower = s.to_lowercase();
    let Some((a, b)) = lower.split_once('-') else {
        return false;
    };
    !b.contains('-')
        && a.len() == 2
        && a.bytes().all(|c| c.is_ascii_lowercase())
        && (2..=4).contains(&b.len())
        && b.bytes().all(|c| c.is_ascii_lowercase())
}

/// `Country[/Region[/City]]` path. Tries the last component first (city),
/// then earlier ones (region), then the country, then any location.
fn select_by_name<'a>(
    relays: &[&'a Relay],
    data: &'a RelayList,
    needle: &str,
) -> Result<Vec<&'a Relay>> {
    let parts: Vec<&str> = needle
        .split('/')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .collect();
    if parts.is_empty() {
        return Err(Error::user("empty location"));
    }
    let country = resolve_country(parts[0])?;
    let prefix = format!("{country}-");
    let candidates: Vec<&str> = parts[1..].iter().rev().copied().collect();

    let mut codes: Vec<&String> = Vec::new();
    for city in &candidates {
        let want_slug = slug(city).replace('_', "");
        codes = data
            .locations
            .iter()
            .filter(|(code, loc)| {
                code.starts_with(&prefix)
                    && slug(&loc.city).replace('_', "").starts_with(&want_slug)
            })
            .map(|(code, _)| code)
            .collect();
        if !codes.is_empty() {
            break;
        }
    }
    if codes.is_empty() && !candidates.is_empty() {
        log::warn(format!(
            "Mullvad has no relay in {needle}; falling back to {}",
            parts[0]
        ));
        codes = data
            .locations
            .keys()
            .filter(|c| c.starts_with(&prefix))
            .collect();
    }
    if codes.is_empty() {
        codes = data
            .locations
            .keys()
            .filter(|c| c.starts_with(&prefix))
            .collect();
    }
    if codes.is_empty() {
        log::warn(format!(
            "Mullvad has no relay in {}; picking any relay",
            parts[0]
        ));
        codes = data.locations.keys().collect();
    }
    Ok(relays
        .iter()
        .copied()
        .filter(|r| codes.contains(&&r.location))
        .collect())
}

// ── Relay-list cache ────────────────────────────────────────────────────────
//
// The full /app/v1/relays response is ~750 KB and is the one API call that
// reliably dies on a filtered network (field report 2026-12-25: body-read
// timeout through NodeMaven). Relays change rarely, so the last good response
// is kept verbatim in the state dir and used when every route fails — setup
// then still reaches device registration (small requests), and `relay` can
// switch relays with no API at all.

/// `<state-dir>/relays.json` — public data, 0644 inside the 0700 state dir.
pub fn cache_path(dir: &Path) -> PathBuf {
    dir.join("relays.json")
}

/// Store the raw API response verbatim (unknown fields included).
pub fn save_cache(dir: &Path, raw: &str) -> Result<()> {
    fs::ensure_private_dir(dir)
        .map_err(|e| Error::with_source(format!("creating {}", dir.display()), e))?;
    fs::write_atomic(&cache_path(dir), raw.as_bytes(), fs::MODE_PUBLIC)
}

/// Parsed cache plus a human-readable age, when a usable one exists. A
/// missing, corrupt or relay-less cache is `None` — it must never break a
/// command.
pub fn load_cache(dir: &Path) -> Option<(RelayList, String)> {
    let path = cache_path(dir);
    let raw = fs::read_text(&path, 8 * 1024 * 1024).ok()?;
    let list = parse_relay_list(&raw).ok()?;
    if list.wireguard.relays.is_empty() {
        return None;
    }
    let age = std::fs::metadata(&path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| SystemTime::now().duration_since(t).ok())
        .map(format_age)
        .unwrap_or_else(|| "unknown age".to_string());
    Some((list, age))
}

/// An explicit `--relay-cache <path>` file (setup, dry-run or real).
pub fn load_cache_file(path: &Path) -> Result<RelayList> {
    let raw = fs::read_text(path, 8 * 1024 * 1024)?;
    serde_json::from_str(&raw)
        .map_err(|e| Error::user(format!("relay cache {}: {e}", path.display())))
}

fn format_age(d: Duration) -> String {
    let s = d.as_secs();
    if s < 90 {
        "just now".to_string()
    } else if s < 5400 {
        format!("{} min ago", s / 60)
    } else if s < 129_600 {
        format!("{} h ago", s / 3600)
    } else {
        format!("{} d ago", s / 86400)
    }
}

/// Weighted choice equivalent to Python `rng.choices(pool, weights, k=1)`.
/// `weights` must be non-empty and every entry >= 1 (callers clamp).
fn weighted_index(weights: &[u64], rng: &mut dyn RngCore) -> usize {
    let total: u64 = weights.iter().sum();
    let mut r = rng.next_u64() % total;
    for (i, &w) in weights.iter().enumerate() {
        if r < w {
            return i;
        }
        r -= w;
    }
    weights.len() - 1
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic xorshift64* so selections are reproducible.
    struct TestRng(u64);
    impl RngCore for TestRng {
        fn next_u32(&mut self) -> u32 {
            self.next_u64() as u32
        }
        fn next_u64(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            x.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            for chunk in dest.chunks_mut(8) {
                let v = self.next_u64().to_le_bytes();
                chunk.copy_from_slice(&v[..chunk.len()]);
            }
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> std::result::Result<(), rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }

    /// Returns the same u64 forever — pins `weighted_index` arithmetic.
    struct FixedRng(u64);
    impl RngCore for FixedRng {
        fn next_u32(&mut self) -> u32 {
            self.0 as u32
        }
        fn next_u64(&mut self) -> u64 {
            self.0
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            for b in dest.iter_mut() {
                *b = self.0 as u8;
            }
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> std::result::Result<(), rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }

    const FIXTURE: &str = r#"{
        "locations": {
            "no-osl": {"country":"Norway","city":"Oslo"},
            "no-bgo": {"country":"Norway","city":"Bergen"},
            "se-got": {"country":"Sweden","city":"Gothenburg"},
            "se-sto": {"country":"Sweden","city":"Stockholm"},
            "us-lax": {"country":"United States","city":"Los Angeles"},
            "us-nyc": {"country":"United States","city":"New York"}
        },
        "wireguard": {"relays": [
            {"hostname":"no-osl-wg-001","location":"no-osl","active":true,"weight":100,
             "ipv4_addr_in":"193.32.249.66","public_key":"k1"},
            {"hostname":"no-osl-wg-002","location":"no-osl","active":true,"weight":1,
             "ipv4_addr_in":"193.32.249.67","public_key":"k2"},
            {"hostname":"no-bgo-wg-001","location":"no-bgo","active":true,
             "ipv4_addr_in":"193.32.249.68","public_key":"k3"},
            {"hostname":"se-got-wg-001","location":"se-got","active":true,"weight":100,
             "ipv4_addr_in":"185.213.154.66","public_key":"k4"},
            {"hostname":"se-sto-wg-001","location":"se-sto","active":false,
             "ipv4_addr_in":"185.213.154.67","public_key":"k5"},
            {"hostname":"us-lax-wg-001","location":"us-lax","active":true,
             "ipv4_addr_in":"89.36.78.66","public_key":"k6"},
            {"hostname":"us-nyc-wg-001","location":"us-nyc","active":true,"weight":0,
             "ipv4_addr_in":"89.36.78.67","public_key":"k7"}
        ]}
    }"#;

    fn fixture() -> RelayList {
        serde_json::from_str(FIXTURE).unwrap()
    }

    fn pick(want: Option<&str>, seed: u64) -> Relay {
        pick_relay(&fixture(), want, &mut TestRng(seed)).unwrap()
    }

    #[test]
    fn none_any_auto_star_pick_active_only() {
        for want in [None, Some("any"), Some("AUTO"), Some("*")] {
            for seed in 1..=40u64 {
                let r = pick(want, seed);
                assert!(r.active, "{want:?} picked inactive {}", r.hostname);
            }
        }
    }

    #[test]
    fn exact_hostname_wins_case_insensitively() {
        for _ in 1..=10u64 {
            let r = pick(Some("NO-OSL-WG-002"), 7);
            assert_eq!(r.hostname, "no-osl-wg-002");
        }
    }

    #[test]
    fn location_code_matches_exactly() {
        for seed in 1..=30u64 {
            let r = pick(Some("no-osl"), seed);
            assert_eq!(r.location, "no-osl");
        }
    }

    #[test]
    fn unknown_city_code_falls_back_to_country_prefix() {
        let mut seen = std::collections::BTreeSet::new();
        for seed in 1..=60u64 {
            let r = pick(Some("no-xyz"), seed);
            assert!(r.location.starts_with("no-"), "{}", r.hostname);
            seen.insert(r.location.clone());
        }
        assert!(seen.contains("no-osl") && seen.contains("no-bgo"));
    }

    #[test]
    fn country_name_selects_country_relays() {
        for seed in 1..=30u64 {
            let r = pick(Some("Norway"), seed);
            assert!(r.location.starts_with("no-"));
            let r = pick(Some("norway"), seed);
            assert!(r.location.starts_with("no-"));
        }
    }

    #[test]
    fn country_city_selects_that_city() {
        for seed in 1..=20u64 {
            assert_eq!(pick(Some("Norway/Oslo"), seed).location, "no-osl");
            assert_eq!(pick(Some("Norway/Bergen"), seed).location, "no-bgo");
        }
    }

    #[test]
    fn three_part_name_tries_city_first() {
        for seed in 1..=20u64 {
            assert_eq!(
                pick(Some("US/California/Los Angeles"), seed).location,
                "us-lax"
            );
        }
    }

    #[test]
    fn unmatched_city_falls_back_to_country() {
        // No San Francisco relay: falls back to any US relay, never non-US.
        for seed in 1..=30u64 {
            let r = pick(Some("US/California/San Francisco"), seed);
            assert!(r.location.starts_with("us-"), "{}", r.hostname);
        }
    }

    #[test]
    fn unknown_country_is_a_user_error() {
        let e = pick_relay(&fixture(), Some("Atlantis"), &mut TestRng(1)).unwrap_err();
        assert!(e.is_user_error());
        assert!(e.to_string().contains("unknown country"));
    }

    #[test]
    fn empty_pool_falls_back_to_all_active() {
        // fi-hel parses as a location code but matches nothing.
        for seed in 1..=20u64 {
            let r = pick(Some("fi-hel"), seed);
            assert!(r.active);
        }
    }

    #[test]
    fn whitespace_only_want_is_a_user_error_not_a_panic() {
        let e = pick_relay(&fixture(), Some("   "), &mut TestRng(1)).unwrap_err();
        assert!(e.is_user_error());
    }

    #[test]
    fn no_active_relays_is_an_error() {
        let mut data = fixture();
        for r in &mut data.wireguard.relays {
            r.active = false;
        }
        let e = pick_relay(&data, None, &mut TestRng(1)).unwrap_err();
        assert!(e.to_string().contains("no active WireGuard relays"));
        let e = pick_relay(
            &RelayList {
                wireguard: crate::mullvad::WireGuardSection { relays: vec![] },
                locations: Default::default(),
            },
            None,
            &mut TestRng(1),
        )
        .unwrap_err();
        assert!(e.is_user_error());
    }

    #[test]
    fn zero_weight_is_clamped_to_one_and_still_pickable() {
        // us-nyc has weight 0 -> clamped to 1; it is the only us-nyc relay.
        assert_eq!(pick(Some("us-nyc"), 3).hostname, "us-nyc-wg-001");
    }

    #[test]
    fn weights_bias_the_choice() {
        // no-osl pool: weights 100 vs 1. Over 4000 draws the heavy relay must
        // dominate (~99%) but the light one must still appear.
        let data = fixture();
        let mut rng = TestRng(42);
        let mut heavy = 0;
        for _ in 0..4000 {
            let r = pick_relay(&data, Some("no-osl"), &mut rng).unwrap();
            if r.hostname == "no-osl-wg-001" {
                heavy += 1;
            }
        }
        assert!(heavy > 3800, "heavy={heavy}");
        assert!(heavy < 4000, "light relay never picked");
    }

    #[test]
    fn weighted_index_arithmetic() {
        // weights [1,3], total 4: r=0 -> idx 0; r=1..3 -> idx 1.
        assert_eq!(weighted_index(&[1, 3], &mut FixedRng(0)), 0);
        assert_eq!(weighted_index(&[1, 3], &mut FixedRng(1)), 1);
        assert_eq!(weighted_index(&[1, 3], &mut FixedRng(3)), 1);
        assert_eq!(weighted_index(&[1, 3], &mut FixedRng(4)), 0); // 4 % 4 = 0
        assert_eq!(weighted_index(&[7], &mut FixedRng(u64::MAX)), 0);
    }

    // ── Slice 44: rotation avoids the current server ────────────────────────

    fn avoid(want: Option<&str>, avoid: Option<&str>, seed: u64) -> Relay {
        pick_relay_avoiding(&fixture(), want, &mut TestRng(seed), avoid).unwrap()
    }

    #[test]
    fn rotation_picks_another_server_in_the_same_location() {
        // no-osl has 001 (weight 100) and 002 (weight 1): avoiding either
        // one must ALWAYS land on the other, weights notwithstanding.
        for seed in 1..=30u64 {
            let r = avoid(Some("no-osl"), Some("no-osl-wg-001"), seed);
            assert_eq!(r.hostname, "no-osl-wg-002");
            let r = avoid(Some("Norway/Oslo"), Some("no-osl-wg-002"), seed);
            assert_eq!(r.hostname, "no-osl-wg-001");
        }
    }

    #[test]
    fn avoidance_is_case_insensitive_and_trims() {
        for seed in 1..=10u64 {
            let r = avoid(Some("no-osl"), Some(" NO-OSL-WG-001 "), seed);
            assert_eq!(r.hostname, "no-osl-wg-002");
        }
    }

    #[test]
    fn an_explicit_hostname_wins_over_avoidance() {
        // The user asked for exactly the server in use: honor it.
        for seed in 1..=10u64 {
            let r = avoid(Some("no-osl-wg-001"), Some("no-osl-wg-001"), seed);
            assert_eq!(r.hostname, "no-osl-wg-001");
        }
    }

    #[test]
    fn single_relay_location_widens_to_the_same_country() {
        // no-bgo has only no-bgo-wg-001: rotation must stay in Norway.
        for seed in 1..=30u64 {
            let r = avoid(Some("no-bgo"), Some("no-bgo-wg-001"), seed);
            assert!(r.location.starts_with("no-"), "{}", r.hostname);
            assert_ne!(r.hostname, "no-bgo-wg-001");
        }
    }

    #[test]
    fn single_relay_country_keeps_the_current_server() {
        let mut data = fixture();
        for r in &mut data.wireguard.relays {
            if r.location.starts_with("no-") && r.hostname != "no-bgo-wg-001" {
                r.active = false;
            }
        }
        for seed in 1..=10u64 {
            let r = pick_relay_avoiding(
                &data,
                Some("no-bgo"),
                &mut TestRng(seed),
                Some("no-bgo-wg-001"),
            )
            .unwrap();
            assert_eq!(r.hostname, "no-bgo-wg-001");
        }
    }

    #[test]
    fn the_any_pool_avoids_the_current_server_too() {
        for seed in 1..=60u64 {
            let r = avoid(None, Some("no-osl-wg-001"), seed);
            assert_ne!(r.hostname, "no-osl-wg-001");
            assert!(r.active);
        }
    }

    #[test]
    fn no_avoidance_matches_pick_relay_exactly() {
        for seed in 1..=20u64 {
            for want in [
                None,
                Some("no-osl"),
                Some("Norway/Oslo"),
                Some("no-osl-wg-002"),
            ] {
                let a = pick_relay(&fixture(), want, &mut TestRng(seed)).unwrap();
                let b = avoid(want, None, seed);
                let c = avoid(want, Some("   "), seed);
                assert_eq!(a.hostname, b.hostname);
                assert_eq!(a.hostname, c.hostname);
            }
        }
    }

    const CACHE_JSON: &str = r#"{"wireguard":{"relays":[{"hostname":"no-osl-wg-001",
        "location":"no-osl","active":true,"ipv4_addr_in":"192.0.2.10","public_key":"k"}]},
        "locations":{"no-osl":{"country":"Norway","city":"Oslo"}},"future_field":1}"#;

    #[test]
    fn cache_roundtrip_is_verbatim_and_private() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("state");
        save_cache(&dir, CACHE_JSON).unwrap();
        // Verbatim: unknown fields survive for a later parser version.
        assert_eq!(
            std::fs::read_to_string(cache_path(&dir)).unwrap(),
            CACHE_JSON
        );
        let (list, age) = load_cache(&dir).unwrap();
        assert_eq!(list.wireguard.relays.len(), 1);
        assert_eq!(list.wireguard.relays[0].hostname, "no-osl-wg-001");
        assert_eq!(age, "just now");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&cache_path(&dir)), 0o644, "public data");
            assert_eq!(mode(&dir), 0o700, "state dir stays private");
        }
    }

    #[test]
    fn missing_or_corrupt_cache_is_none_not_an_error() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(load_cache(tmp.path()).is_none());
        save_cache(tmp.path(), "{ not json").unwrap();
        assert!(load_cache(tmp.path()).is_none());
        // A valid JSON body with the wrong shape must also be rejected.
        save_cache(tmp.path(), r#"{"wireguard":{}}"#).unwrap();
        assert!(load_cache(tmp.path()).is_none());
    }

    #[test]
    fn explicit_cache_file_errors_name_the_path() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("relays.json");
        std::fs::write(&p, "{ nope").unwrap();
        let e = load_cache_file(&p).unwrap_err();
        assert!(e.is_user_error());
        assert!(e.to_string().contains("relay cache"), "{e}");
        assert!(e.to_string().contains("relays.json"), "{e}");
        let e = load_cache_file(&tmp.path().join("missing.json")).unwrap_err();
        assert!(e.to_string().contains("missing.json"), "{e}");
        std::fs::write(&p, CACHE_JSON).unwrap();
        assert_eq!(load_cache_file(&p).unwrap().wireguard.relays.len(), 1);
    }

    #[test]
    fn age_formatting() {
        assert_eq!(format_age(Duration::from_secs(10)), "just now");
        assert_eq!(format_age(Duration::from_secs(300)), "5 min ago");
        assert_eq!(format_age(Duration::from_secs(7200)), "2 h ago");
        assert_eq!(format_age(Duration::from_secs(172_800)), "2 d ago");
    }
}
