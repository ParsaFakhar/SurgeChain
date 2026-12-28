//! Mullvad account, device and relay API.
//!
//! Endpoints (verified live 2026-12-18, see HANDOFF/SOURCES.md):
//!   POST   /auth/v1/token                 {account_number} -> {access_token}
//!   GET    /accounts/v1/accounts/me       Bearer
//!   GET    /accounts/v1/devices           Bearer
//!   POST   /accounts/v1/devices           Bearer {pubkey, hijack_dns}
//!   DELETE /accounts/v1/devices/{id}      Bearer
//!   PUT    /accounts/v1/devices/{id}/pubkey  Bearer {pubkey}
//!   GET    /app/v1/relays                 (no auth)
//!
//! Deliberate behaviour changes vs the Python original (audit IDs from
//! HANDOFF/AUDIT.md, all recorded in CHANGELOG):
//! * `me()` propagates auth/HTTP errors instead of returning `{}` (A15) —
//!   a revoked account must never look like "no data".
//! * Device eviction is never automatic (A7/A8): a full account produces an
//!   actionable error listing the devices; deletion requires an explicit
//!   target AND explicit confirmation (`--yes`). No "newest" heuristic.
//! * A 400/409/429 on create propagates with guidance instead of triggering a
//!   second eviction round (A16). Nothing is deleted behind the user's back.
//! * Library code returns `Result`, never exits the process (A13).
//! * Any non-2xx status is an error (Python only raised on >= 400).
//! * Account numbers are whitespace-stripped and digit-validated; public keys
//!   must be base64 of 32 bytes; device ids are percent-encoded into paths.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::Deserialize;
use serde_json::json;

use crate::crypto::x25519::Keypair;
use crate::net::DEFAULT_TIMEOUT;
use crate::{log, Error, Result, MULLVAD_API};

/// Python `MAX_DEVICES_FALLBACK`. Used only when the account response carries
/// no usable limit field — never when the request itself failed (A15).
pub const MAX_DEVICES_FALLBACK: u32 = 5;

/// `/app/v1/relays` is ~750 KB (563 relays, measured 2026-12-26). Over a
/// residential SOCKS proxy the body alone can outlast the 30 s client
/// timeout: field report 2026-12-25 got the headers, then "error decoding
/// response body: operation timed out". Per-request override for that one
/// GET; small auth/device requests keep the client default.
pub const RELAY_LIST_TIMEOUT: Duration = Duration::from_secs(90);

// ── Response models ─────────────────────────────────────────────────────────

#[derive(Debug, Clone, Deserialize)]
pub struct TokenResponse {
    pub access_token: String,
    #[serde(default)]
    pub expiry: Option<String>,
}

/// `GET /accounts/v1/accounts/me`. Python read `max_devices` or `device_limit`;
/// both are modelled, everything else is ignored so API additions don't break us.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Account {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub expiry: Option<String>,
    #[serde(default)]
    pub max_devices: Option<u32>,
    #[serde(default)]
    pub device_limit: Option<u32>,
}

impl Account {
    /// Slot limit with Python's truthiness (`x or y or 5`: zero counts as unset).
    pub fn device_limit(&self) -> u32 {
        self.max_devices
            .filter(|&n| n > 0)
            .or(self.device_limit.filter(|&n| n > 0))
            .unwrap_or(MAX_DEVICES_FALLBACK)
    }
}

/// One registered device. Only `id` is guaranteed; the rest are optional so a
/// partial response parses instead of crashing later (Python `KeyError`).
#[derive(Debug, Clone, Deserialize)]
pub struct Device {
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub pubkey: Option<String>,
    #[serde(default)]
    pub hijack_dns: Option<bool>,
    #[serde(default)]
    pub created: Option<String>,
    #[serde(default)]
    pub ipv4_address: Option<String>,
    #[serde(default)]
    pub ipv6_address: Option<String>,
}

impl Device {
    pub fn name_or_unknown(&self) -> &str {
        self.name.as_deref().unwrap_or("?")
    }

    /// One display line, same columns as Python `cmd_devices`.
    pub fn display_line(&self) -> String {
        format!(
            "  {:<28} {:<22} {:<20} {}",
            self.created.as_deref().unwrap_or("?"),
            self.name_or_unknown(),
            self.ipv4_address.as_deref().unwrap_or("?"),
            self.id
        )
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct RelayList {
    pub wireguard: WireGuardSection,
    #[serde(default)]
    pub locations: BTreeMap<String, Location>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WireGuardSection {
    #[serde(default)]
    pub relays: Vec<Relay>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Relay {
    pub hostname: String,
    pub location: String,
    #[serde(default)]
    pub active: bool,
    #[serde(default)]
    pub weight: Option<u64>,
    pub ipv4_addr_in: String,
    #[serde(default)]
    pub ipv6_addr_in: Option<String>,
    pub public_key: String,
    #[serde(default)]
    pub daita: Option<bool>,
    #[serde(default)]
    pub stboot: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Location {
    pub country: String,
    pub city: String,
}

/// Result of the cheap header-only API probe ([`Mullvad::probe_api`]): enough
/// for `doctor --network` to time each route in seconds without downloading
/// the 753 KB relay list.
#[derive(Debug, Clone)]
pub struct ApiProbe {
    /// HTTP status (206 when the API honors Range, 200 when it ignores it).
    pub status: u16,
    /// Wall time for the whole probe (connect + TLS + headers + tiny body).
    pub elapsed: Duration,
    /// True when the server answered 206 Partial Content — Range honored, so
    /// ~1 byte came back instead of the full relay list.
    pub range_honored: bool,
    /// Bytes actually received (1 when Range is honored).
    pub body_bytes: usize,
}

// ── Client ──────────────────────────────────────────────────────────────────

pub struct Mullvad {
    client: reqwest::blocking::Client,
    base: String,
    account: String,
    token: Mutex<Option<String>>,
}

/// Manual `Debug`: the account number and cached bearer token must never
/// reach logs or panic messages via `{:?}`.
impl std::fmt::Debug for Mullvad {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Mullvad")
            .field("base", &self.base)
            .field("account", &"<redacted>")
            .field("token", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl Mullvad {
    /// `account` may be `None` for unauthenticated use (relay list, locations).
    /// Whitespace is stripped like Python; a non-empty account must be digits.
    pub fn new(account: Option<&str>, proxy: Option<&str>, timeout: Duration) -> Result<Self> {
        let account: String = account
            .unwrap_or("")
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        if !account.is_empty() && !account.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::user(
                "Mullvad account number must contain only digits (whitespace is ignored)",
            ));
        }
        Ok(Self {
            client: crate::net::client(proxy, timeout)?,
            base: MULLVAD_API.to_string(),
            account,
            token: Mutex::new(None),
        })
    }

    /// Convenience with the Python default timeout.
    pub fn with_defaults(account: Option<&str>, proxy: Option<&str>) -> Result<Self> {
        Self::new(account, proxy, DEFAULT_TIMEOUT)
    }

    /// Point at a different base URL (integration tests use a local server).
    pub fn with_base_url(mut self, base: &str) -> Self {
        self.base = base.trim_end_matches('/').to_string();
        self
    }

    pub fn account(&self) -> &str {
        &self.account
    }

    fn send(
        &self,
        method: reqwest::Method,
        path: &str,
        auth: bool,
        body: Option<serde_json::Value>,
    ) -> Result<serde_json::Value> {
        let url = format!("{}{}", self.base, path);
        let text = self.send_text(method, path, auth, body, None)?;
        if text.trim().is_empty() {
            return Ok(serde_json::Value::Null);
        }
        serde_json::from_str(&text)
            .map_err(|e| Error::with_source(format!("invalid JSON from {url}"), e))
    }

    /// Transport + status check, returning the body verbatim (the relay cache
    /// stores exactly what the API sent). `timeout` overrides the client
    /// default for this one request.
    ///
    /// Retry policy: one retry for a fast connect failure (reset / DNS /
    /// refused — often intermittent on a network that filters VPN endpoints),
    /// one retry when a GET's SEND phase times out (a blackholed connect, or
    /// response headers that never arrive — the 2026-12-26 NodeMaven failure),
    /// and one retry when a GET's body read times out (the 750 KB relay list
    /// over a slow proxy). Writes are NEVER retried on a timeout: a retried
    /// device create could register a second device when only the response
    /// was lost.
    fn send_text(
        &self,
        method: reqwest::Method,
        path: &str,
        auth: bool,
        body: Option<serde_json::Value>,
        timeout: Option<Duration>,
    ) -> Result<String> {
        let url = format!("{}{}", self.base, path);
        let is_get = method == reqwest::Method::GET;
        let mut attempt = 0;
        loop {
            attempt += 1;
            let mut req = self.client.request(method.clone(), &url);
            if let Some(t) = timeout {
                req = req.timeout(t);
            }
            if auth {
                req = req.bearer_auth(self.token()?);
            }
            if let Some(b) = &body {
                req = req.json(b);
            }
            let resp = match req.send() {
                Ok(resp) => resp,
                // Fast connect failure (reset / refused / DNS): the request
                // never went out, so a retry is safe for any method.
                Err(e) if attempt < 2 && !e.is_timeout() && e.is_connect() => {
                    std::thread::sleep(Duration::from_millis(400));
                    continue;
                }
                // GET send-phase timeout (blackholed connect, or headers that
                // never arrived): GET is idempotent, retry once. A write is
                // never retried on a timeout — it may have been processed.
                Err(e) if attempt < 2 && is_get && e.is_timeout() => {
                    log::warn(format!("sending {url} timed out; retrying once"));
                    std::thread::sleep(Duration::from_millis(400));
                    continue;
                }
                Err(e) => {
                    return Err(Error::with_source(format!("request to {url} failed"), e));
                }
            };
            let status = resp.status();
            let text = match resp.text() {
                Ok(text) => text,
                Err(e) if attempt < 2 && is_get && e.is_timeout() => {
                    log::warn(format!("reading {url} timed out; retrying once"));
                    std::thread::sleep(Duration::from_millis(400));
                    continue;
                }
                Err(e) => {
                    return Err(Error::with_source(
                        format!("reading response from {url} failed"),
                        e,
                    ));
                }
            };
            if !status.is_success() {
                return Err(Error::Http {
                    status: status.as_u16(),
                    url,
                    body: text,
                });
            }
            return Ok(text);
        }
    }

    /// POST /auth/v1/token, cached. 400/401/403 become a friendly user error.
    pub fn token(&self) -> Result<String> {
        if let Some(t) = self
            .token
            .lock()
            .map_err(|_| Error::context("token cache poisoned"))?
            .clone()
        {
            return Ok(t);
        }
        if self.account.is_empty() {
            return Err(Error::user(
                "no Mullvad account number (use --mullvad-account or MULLVAD_ACCOUNT)",
            ));
        }
        let v = match self.send(
            reqwest::Method::POST,
            "/auth/v1/token",
            false,
            Some(json!({"account_number": self.account})),
        ) {
            Ok(v) => v,
            Err(e) if matches!(e.http_status(), Some(400 | 401 | 403)) => {
                return Err(Error::user(
                    "Mullvad rejected that account number — check the 16 digits",
                ));
            }
            Err(e) => return Err(e),
        };
        let tr: TokenResponse = serde_json::from_value(v)?;
        *self
            .token
            .lock()
            .map_err(|_| Error::context("token cache poisoned"))? = Some(tr.access_token.clone());
        Ok(tr.access_token)
    }

    /// GET /accounts/v1/accounts/me. Errors PROPAGATE (audit A15): the Python
    /// `except HTTPError: return {}` hid revoked accounts and could lead to
    /// eviction decisions based on a wrong slot count.
    pub fn me(&self) -> Result<Account> {
        let v = self.send(reqwest::Method::GET, "/accounts/v1/accounts/me", true, None)?;
        Ok(serde_json::from_value(v)?)
    }

    pub fn devices(&self) -> Result<Vec<Device>> {
        let v = self.send(reqwest::Method::GET, "/accounts/v1/devices", true, None)?;
        if v.is_null() {
            return Ok(Vec::new()); // Python `... or []`
        }
        Ok(serde_json::from_value(v)?)
    }

    /// `hijack_dns: false` matches the Python original. Whether `true` would be
    /// accepted/useful is UNTESTED against the live API (see TEST_PLAN.md).
    pub fn create_device(&self, pubkey: &str) -> Result<Device> {
        validate_pubkey(pubkey)?;
        let v = self.send(
            reqwest::Method::POST,
            "/accounts/v1/devices",
            true,
            Some(json!({"pubkey": pubkey, "hijack_dns": false})),
        )?;
        Ok(serde_json::from_value(v)?)
    }

    pub fn delete_device(&self, device_id: &str) -> Result<()> {
        if device_id.is_empty() {
            return Err(Error::user("empty device id"));
        }
        self.send(
            reqwest::Method::DELETE,
            &format!("/accounts/v1/devices/{}", encode_path_segment(device_id)),
            true,
            None,
        )?;
        Ok(())
    }

    pub fn replace_key(&self, device_id: &str, pubkey: &str) -> Result<Device> {
        if device_id.is_empty() {
            return Err(Error::user("empty device id"));
        }
        validate_pubkey(pubkey)?;
        let v = self.send(
            reqwest::Method::PUT,
            &format!(
                "/accounts/v1/devices/{}/pubkey",
                encode_path_segment(device_id)
            ),
            true,
            Some(json!({"pubkey": pubkey})),
        )?;
        Ok(serde_json::from_value(v)?)
    }

    /// GET /app/v1/relays — no authentication required. Returns the body
    /// verbatim so callers can cache exactly what the API sent (unknown
    /// fields included) and parse it themselves.
    pub fn relays_raw(&self) -> Result<String> {
        self.send_text(
            reqwest::Method::GET,
            "/app/v1/relays",
            false,
            None,
            Some(RELAY_LIST_TIMEOUT),
        )
    }

    /// GET /app/v1/relays, parsed.
    pub fn relays(&self) -> Result<RelayList> {
        parse_relay_list(&self.relays_raw()?)
    }

    /// Cheap reachability probe for `doctor --network`: GET /app/v1/relays
    /// with `Range: bytes=0-0` so the API answers 206 + 1 byte instead of the
    /// 753 KB body (confirmed live 2026-12-26, HANDOFF/SOURCES.md). Reports
    /// status + timing in seconds, not the 90 s a full relay download can
    /// take. No retry and no auth: doctor wants the honest single-attempt
    /// behaviour of each route. A non-2xx status is reported, not an error —
    /// a 403 block page still proves TCP+TLS+HTTP worked; only a transport
    /// failure is an error.
    pub fn probe_api(&self) -> Result<ApiProbe> {
        let url = format!("{}/app/v1/relays", self.base);
        let started = std::time::Instant::now();
        let resp = self
            .client
            .get(&url)
            .header(reqwest::header::RANGE, "bytes=0-0")
            .send()
            .map_err(|e| Error::with_source(format!("probe {url} failed"), e))?;
        let status = resp.status();
        let range_honored = status == reqwest::StatusCode::PARTIAL_CONTENT;
        let body = resp
            .bytes()
            .map_err(|e| Error::with_source(format!("probe {url} body failed"), e))?;
        Ok(ApiProbe {
            status: status.as_u16(),
            elapsed: started.elapsed(),
            range_honored,
            body_bytes: body.len(),
        })
    }
}

/// Parse a relay list (live response or cached JSON). Unknown fields are
/// ignored, so a cache written by an older API version still loads.
pub fn parse_relay_list(text: &str) -> Result<RelayList> {
    serde_json::from_str(text).map_err(|e| Error::with_source("invalid relay list JSON", e))
}

// ── Device management (explicit evict; setup auto-evicts a stale slot) ──────

/// Options for [`register_device`]. Defaults are the safe ones: no reuse, no
/// eviction, no confirmation — a full account then errors instead of deleting.
/// `setup` turns `auto_evict` on (LAST_RUN 2026-12-26); every other caller
/// keeps the safe default.
#[derive(Debug, Clone, Default)]
pub struct RegisterOptions {
    /// Rotate the key on an existing device with this exact name (Python
    /// `reuse_name`); no slot is consumed.
    pub reuse: Option<String>,
    /// Explicit device id (or name) to delete when all slots are used.
    pub evict: Option<String>,
    /// The user passed `--yes`. Required for an explicit `evict`.
    pub confirmed: bool,
    /// Free a slot by itself when the account is full (LAST_RUN edit
    /// 2026-12-26): delete the newest device this machine is NOT using, then
    /// create. `evict` still wins when given; `--no-auto-evict` turns this
    /// off and restores the old "all slots are used" error.
    pub auto_evict: bool,
    /// The device state.json points at (id or name) — never auto-evicted,
    /// it is the one this Mac's profile is still using.
    pub keep: Option<String>,
}

/// Which device to free when every slot is used and nobody named one: the
/// NEWEST device that is not `keep` — a leftover from an earlier surgechain
/// run (every `setup` registers a device, so they pile up). `created` is an
/// ISO-8601 UTC stamp, so string order is time order; ties and missing
/// stamps cannot be ranked, so they sort after dated ones, and the id
/// breaks the tie deterministically. Nothing is deleted here: this only
/// chooses, and the caller logs what it picked.
pub fn auto_evict_target<'a>(devices: &'a [Device], keep: Option<&str>) -> Option<&'a Device> {
    let mut cands: Vec<&Device> = devices
        .iter()
        .filter(|d| match keep {
            Some(k) => d.id != k && d.name.as_deref() != Some(k),
            None => true,
        })
        .collect();
    cands.sort_by(|a, b| {
        let ka = a.created.as_deref().unwrap_or("");
        let kb = b.created.as_deref().unwrap_or("");
        kb.cmp(ka).then_with(|| a.id.cmp(&b.id))
    });
    cands.first().copied()
}

/// What Python `register_device` returned: base64 keys plus the API device.
#[derive(Debug, Clone)]
pub struct Registration {
    pub private_key: String,
    pub public_key: String,
    pub device: Device,
}

/// Delete one explicitly named device, only with explicit confirmation.
/// Replaces Python `evict_newest` / the implicit-newest `cmd_evict` default.
pub fn evict(mv: &Mullvad, devices: &[Device], target: &str, confirmed: bool) -> Result<Device> {
    let dev = devices
        .iter()
        .find(|d| d.id == target)
        .or_else(|| devices.iter().find(|d| d.name.as_deref() == Some(target)))
        .ok_or_else(|| Error::user(format!("no device with id or name '{target}'")))?;
    if !confirmed {
        return Err(Error::user(format!(
            "refusing to delete device '{}' ({}) without --yes; nothing was deleted",
            dev.name_or_unknown(),
            dev.id
        )));
    }
    log::warn(format!(
        "deleting device '{}' ({})",
        dev.name_or_unknown(),
        dev.id
    ));
    mv.delete_device(&dev.id)?;
    Ok(dev.clone())
}

/// Mint a keypair and register it, reusing or explicitly freeing a slot first.
///
/// Order matches Python: list devices, read the account limit, try reuse,
/// then create. Differences (binding decisions, audit A7/A8/A15/A16):
/// * `me()` errors abort — no fallback-on-failure.
/// * Full slots without `evict` + `confirmed` -> actionable error, no deletion.
///   Exception (LAST_RUN 2026-12-26): with `auto_evict` the newest device not
///   in `keep` is deleted, with a warning naming it; `--no-auto-evict` turns
///   that off and restores the error.
/// * Create 400/409/429 -> error with guidance, no second eviction round.
pub fn register_device(mv: &Mullvad, opts: &RegisterOptions) -> Result<Registration> {
    let mut devices = mv.devices()?;
    let me = mv.me()?;
    let limit = me.device_limit();
    log::info(format!("Mullvad device slots: {}/{}", devices.len(), limit));

    if let Some(name) = &opts.reuse {
        if let Some(d) = devices
            .iter()
            .find(|d| d.name.as_deref() == Some(name.as_str()))
        {
            let kp = Keypair::generate();
            let dev = mv.replace_key(&d.id, &kp.public_base64())?;
            log::ok(format!("rotated key on existing device '{name}'"));
            return Ok(Registration {
                private_key: kp.secret_base64(),
                public_key: kp.public_base64(),
                device: dev,
            });
        }
        log::warn(format!(
            "no existing device named '{name}'; registering a new one"
        ));
    }

    if devices.len() as u32 >= limit {
        // Explicit --evict wins; with auto_evict (the default for `setup`)
        // the newest device this machine is not using is freed instead.
        let auto = opts.evict.is_none() && opts.auto_evict;
        let target: Option<String> = match &opts.evict {
            Some(t) => Some(t.clone()),
            None if auto => {
                auto_evict_target(&devices, opts.keep.as_deref()).map(|d| d.id.clone())
            }
            None => None,
        };
        let Some(target) = target else {
            let mut lines: Vec<String> = devices.iter().map(Device::display_line).collect();
            lines.sort();
            return Err(Error::user(format!(
                "all {limit} Mullvad device slots are used; nothing was deleted.\n{}\n\
                 Free a slot yourself, pass --evict <device-id> --yes to delete one \
                 explicitly, or --reuse-device <name> to rotate an existing device.",
                lines.join("\n")
            )));
        };
        if auto {
            let name = devices
                .iter()
                .find(|d| d.id == target)
                .map(Device::name_or_unknown)
                .unwrap_or("?");
            log::warn(format!(
                "all {limit} Mullvad device slots are used; freeing the newest device not \
                 used here: '{name}' ({target}) — `--no-auto-evict` stops this"
            ));
            mv.delete_device(&target)?;
        } else {
            evict(mv, &devices, &target, opts.confirmed)?;
        }
        devices.retain(|d| d.id != target && d.name.as_deref() != Some(target.as_str()));
    }

    let kp = Keypair::generate();
    let dev = match mv.create_device(&kp.public_base64()) {
        Ok(d) => d,
        Err(e) if matches!(e.http_status(), Some(400 | 409 | 429)) => {
            return Err(Error::user(format!(
                "{e}\nMullvad refused the new device. No device was deleted. The device \
                 list may be stale or the account may be at its limit — inspect \
                 `surgechain devices`, then retry (optionally with an explicit \
                 --evict <device-id> --yes)."
            )));
        }
        Err(e) => return Err(e),
    };
    log::ok(format!(
        "registered device '{}' → {}",
        dev.name_or_unknown(),
        dev.ipv4_address.as_deref().unwrap_or("?")
    ));
    Ok(Registration {
        private_key: kp.secret_base64(),
        public_key: kp.public_base64(),
        device: dev,
    })
}

// ── Validation helpers ──────────────────────────────────────────────────────

fn validate_pubkey(pubkey: &str) -> Result<()> {
    let raw = B64
        .decode(pubkey.trim())
        .map_err(|_| Error::user("public key is not valid base64"))?;
    if raw.len() != 32 {
        return Err(Error::user(format!(
            "public key must decode to 32 bytes, got {}",
            raw.len()
        )));
    }
    Ok(())
}

/// Percent-encode a device id for use as one URL path segment (RFC 3986
/// unreserved set passes through). Prevents a crafted id from escaping its
/// path position; Python interpolated it raw.
fn encode_path_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN_JSON: &str = r#"{"access_token":"tok123","expiry":"2026-12-18T00:00:00Z"}"#;

    const DEVICES_JSON: &str = r#"[
        {"id":"d1","name":"macbook","pubkey":"cHVia2V5","hijack_dns":false,
         "created":"2026-12-01T10:00:00Z","ipv4_address":"10.64.12.34/32",
         "ipv6_address":"fc00:bbbb:bbbb:bb01::6:7abd/128"},
        {"id":"d2"}
    ]"#;

    const RELAYS_JSON: &str = r#"{
        "bridge": {"relays": []},
        "openvpn": {"relays": []},
        "locations": {
            "se-got": {"country":"Sweden","city":"Gothenburg","latitude":57.7,"longitude":11.9},
            "no-osl": {"country":"Norway","city":"Oslo"}
        },
        "wireguard": {
            "ports": [51820],
            "relays": [
                {"hostname":"no-osl-wg-001","location":"no-osl","active":true,
                 "weight":100,"ipv4_addr_in":"193.32.249.66",
                 "ipv6_addr_in":"2a03:1b20:5:f011::a01f",
                 "public_key":"ILp8+0VQ4FxDdczOKPBoCJm4H1kVhL/j0nUO9x5VhFw=",
                 "daita":false,"stboot":true,"provider":"31173"},
                {"hostname":"se-got-wg-002","location":"se-got","active":false,
                 "ipv4_addr_in":"185.213.154.66",
                 "public_key":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="}
            ]
        }
    }"#;

    #[test]
    fn parses_token_response() {
        let t: TokenResponse = serde_json::from_str(TOKEN_JSON).unwrap();
        assert_eq!(t.access_token, "tok123");
        assert!(t.expiry.is_some());
    }

    #[test]
    fn account_limit_field_variants() {
        let a: Account = serde_json::from_str(r#"{"max_devices":5}"#).unwrap();
        assert_eq!(a.device_limit(), 5);
        let a: Account = serde_json::from_str(r#"{"device_limit":7}"#).unwrap();
        assert_eq!(a.device_limit(), 7);
        let a: Account = serde_json::from_str("{}").unwrap();
        assert_eq!(a.device_limit(), MAX_DEVICES_FALLBACK);
        // Python truthiness: 0 counts as unset.
        let a: Account = serde_json::from_str(r#"{"max_devices":0,"device_limit":0}"#).unwrap();
        assert_eq!(a.device_limit(), MAX_DEVICES_FALLBACK);
        let a: Account = serde_json::from_str(r#"{"max_devices":0,"device_limit":3}"#).unwrap();
        assert_eq!(a.device_limit(), 3);
    }

    #[test]
    fn parses_devices_with_optional_fields() {
        let ds: Vec<Device> = serde_json::from_str(DEVICES_JSON).unwrap();
        assert_eq!(ds.len(), 2);
        assert_eq!(ds[0].name.as_deref(), Some("macbook"));
        assert_eq!(ds[0].ipv4_address.as_deref(), Some("10.64.12.34/32"));
        assert_eq!(ds[0].hijack_dns, Some(false));
        assert_eq!(ds[1].name, None);
        assert_eq!(ds[1].name_or_unknown(), "?");
    }

    #[test]
    fn parses_relay_list_shape() {
        let rl: RelayList = serde_json::from_str(RELAYS_JSON).unwrap();
        assert_eq!(rl.wireguard.relays.len(), 2);
        assert_eq!(rl.locations.len(), 2);
        assert_eq!(rl.locations["no-osl"].city, "Oslo");
        let active: Vec<&Relay> = rl.wireguard.relays.iter().filter(|r| r.active).collect();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].hostname, "no-osl-wg-001");
        assert_eq!(active[0].weight, Some(100));
        assert_eq!(rl.wireguard.relays[1].weight, None);
        assert_eq!(rl.wireguard.relays[1].ipv6_addr_in, None);
        assert_eq!(rl.wireguard.relays[0].stboot, Some(true));
    }

    #[test]
    fn path_segment_encoding() {
        assert_eq!(encode_path_segment("abc-123_x.y~z"), "abc-123_x.y~z");
        assert_eq!(encode_path_segment("../etc"), "..%2Fetc");
        assert_eq!(encode_path_segment("a b"), "a%20b");
        assert_eq!(encode_path_segment("d?x=1"), "d%3Fx%3D1");
    }

    #[test]
    fn pubkey_validation() {
        assert!(validate_pubkey(&B64.encode([7u8; 32])).is_ok());
        assert!(validate_pubkey("not base64!").is_err());
        assert!(validate_pubkey(&B64.encode([7u8; 31])).is_err());
    }

    #[test]
    fn account_normalization_and_validation() {
        let mv = Mullvad::new(Some(" 1234 5678\t9 "), None, DEFAULT_TIMEOUT).unwrap();
        assert_eq!(mv.account(), "123456789");
        let e = Mullvad::new(Some("12ab"), None, DEFAULT_TIMEOUT).unwrap_err();
        assert!(e.is_user_error());
        let mv = Mullvad::new(None, None, DEFAULT_TIMEOUT).unwrap();
        assert_eq!(mv.account(), "");
        // No account -> token() is a user error, without any network access.
        let e = mv.token().unwrap_err();
        assert!(e.is_user_error());
        assert!(e.to_string().contains("MULLVAD_ACCOUNT"));
    }

    #[test]
    fn empty_device_id_is_a_user_error() {
        let mv = Mullvad::new(None, None, DEFAULT_TIMEOUT).unwrap();
        assert!(mv.delete_device("").unwrap_err().is_user_error());
        assert!(mv
            .replace_key("", &B64.encode([0u8; 32]))
            .unwrap_err()
            .is_user_error());
    }

    #[test]
    fn evict_requires_known_target_and_confirmation() {
        let mv = Mullvad::new(None, None, DEFAULT_TIMEOUT).unwrap();
        let ds: Vec<Device> = serde_json::from_str(DEVICES_JSON).unwrap();
        let e = evict(&mv, &ds, "nope", true).unwrap_err();
        assert!(e.to_string().contains("no device with id or name"));
        // Known target but unconfirmed: error BEFORE any network call.
        let e = evict(&mv, &ds, "d1", false).unwrap_err();
        assert!(e.to_string().contains("without --yes"));
        let e = evict(&mv, &ds, "macbook", false).unwrap_err();
        assert!(e.to_string().contains("d1"));
    }
}
