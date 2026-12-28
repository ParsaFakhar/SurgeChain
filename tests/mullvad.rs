//! Mullvad API client integration tests against a fake local HTTP server.
//!
//! No live Mullvad traffic. The server serves a scripted sequence of
//! responses (one connection per request, `Connection: close`), records every
//! request, and exits after the script or an 8 s deadline — so a misbehaving
//! client can never hang the suite (lesson from the Run-2 shim test hang).
//!
//! Regression tests are labelled with the audit IDs they pin (HANDOFF/AUDIT.md).

use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use surgechain::crypto::x25519::Keypair;
use surgechain::mullvad::{auto_evict_target, register_device, Device, Mullvad, RegisterOptions};

const ACCOUNT: &str = "1234567890123456";
const TOKEN_OK: &str = r#"{"access_token":"t","expiry":"2026-12-18T00:00:00Z"}"#;

#[derive(Debug, Clone)]
struct Recorded {
    method: String,
    path: String,
    auth: Option<String>,
    range: Option<String>,
    body: String,
}

/// How a scripted step misbehaves, to exercise each timeout/retry arm.
#[derive(Debug, Clone, Copy)]
enum Stall {
    /// Answer normally (full body).
    None,
    /// Promise the full body in Content-Length, send half, then park — a
    /// body-read timeout (field report 2026-12-25).
    Body,
    /// Read the request but send NO response headers, then park — a
    /// send-phase timeout (field report 2026-12-26: NodeMaven "error sending
    /// request … operation timed out").
    Send,
}

struct FakeApi {
    addr: SocketAddr,
    recorded: Arc<Mutex<Vec<Recorded>>>,
    handle: Option<std::thread::JoinHandle<()>>,
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn serve(script: Vec<(u16, String)>) -> FakeApi {
    serve_script(
        script
            .into_iter()
            .map(|(s, b)| (s, b, Stall::None))
            .collect(),
    )
}

/// Like [`serve`], but a [`Stall`] step misbehaves: `Body` promises the full
/// body in Content-Length, sends only half, then keeps the connection open
/// (a body-read timeout, 2026-12-25); `Send` reads the request but never
/// answers (a send-phase timeout, 2026-12-26). Both park until the client
/// gives up, so a misbehaving client can never hang the suite.
fn serve_script(script: Vec<(u16, String, Stall)>) -> FakeApi {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let rec = recorded.clone();
    let handle = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(8);
        for (status, body, stall) in script {
            // Nonblocking accept with a deadline: never park forever in accept4.
            let mut stream = loop {
                match listener.accept() {
                    Ok((s, _)) => break s,
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        if Instant::now() >= deadline {
                            return;
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => return,
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut buf: Vec<u8> = Vec::new();
            let mut tmp = [0u8; 4096];
            let head_end = loop {
                if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
                    break pos + 4;
                }
                match stream.read(&mut tmp) {
                    Ok(0) | Err(_) => return,
                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                }
            };
            let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
            let content_length: usize = head
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    if k.eq_ignore_ascii_case("content-length") {
                        v.trim().parse().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            while buf.len() < head_end + content_length {
                match stream.read(&mut tmp) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                }
            }
            let mut lines = head.lines();
            let request_line = lines.next().unwrap_or("").to_string();
            let mut parts = request_line.split(' ');
            let method = parts.next().unwrap_or("").to_string();
            let path = parts.next().unwrap_or("").to_string();
            let auth = lines.find_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.eq_ignore_ascii_case("authorization") {
                    Some(v.trim().to_string())
                } else {
                    None
                }
            });
            let body_str =
                String::from_utf8_lossy(&buf[head_end..head_end + content_length]).to_string();
            let range = head.lines().find_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.eq_ignore_ascii_case("range") {
                    Some(v.trim().to_string())
                } else {
                    None
                }
            });
            rec.lock().unwrap().push(Recorded {
                method,
                path,
                auth,
                range,
                body: body_str,
            });
            let head = format!(
                "HTTP/1.1 {status} R\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let mut w = &stream;
            match stall {
                Stall::Send => {
                    // No response at all: the client's send() times out waiting
                    // for headers. Park until it closes its side; the next
                    // accept must be ready immediately for the retry.
                    let mut sink = [0u8; 64];
                    while let Ok(n) = stream.read(&mut sink) {
                        if n == 0 {
                            break;
                        }
                    }
                }
                Stall::Body => {
                    if w.write_all(head.as_bytes()).is_err() {
                        return;
                    }
                    if w.write_all(&body.as_bytes()[..body.len() / 2]).is_err() {
                        return;
                    }
                    let _ = w.flush();
                    // Park until the client times out and closes its side.
                    let mut sink = [0u8; 64];
                    while let Ok(n) = stream.read(&mut sink) {
                        if n == 0 {
                            break;
                        }
                    }
                }
                Stall::None => {
                    let resp = format!("{head}{body}");
                    if w.write_all(resp.as_bytes()).is_err() {
                        return;
                    }
                }
            }
            let _ = stream.shutdown(std::net::Shutdown::Write);
        }
    });
    FakeApi {
        addr,
        recorded,
        handle: Some(handle),
    }
}

impl FakeApi {
    /// Join (bounded by the server deadline) and hand back the recorded traffic.
    fn finish(mut self) -> Vec<Recorded> {
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        Arc::try_unwrap(self.recorded)
            .expect("server thread still holds the record")
            .into_inner()
            .unwrap()
    }
}

fn client(fake: &FakeApi) -> Mullvad {
    Mullvad::new(Some(ACCOUNT), None, Duration::from_secs(2))
        .unwrap()
        .with_base_url(&format!("http://{}", fake.addr))
}

fn device_json(id: &str, name: &str, created: &str) -> String {
    format!(
        r#"{{"id":"{id}","name":"{name}","pubkey":"cHVia2V5","hijack_dns":false,"created":"{created}","ipv4_address":"10.64.0.2/32","ipv6_address":"fc00::2/128"}}"#
    )
}

fn devices_json(n: usize) -> String {
    let items: Vec<String> = (0..n)
        .map(|i| {
            device_json(
                &format!("d{i}"),
                &format!("dev{i}"),
                &format!("2026-12-{:02}T00:00:00Z", i + 1),
            )
        })
        .collect();
    format!("[{}]", items.join(","))
}

/// A15: an auth failure on `me()` must propagate, never become "no data".
#[test]
fn me_propagates_auth_error_a15() {
    let fake = serve(vec![
        (200, TOKEN_OK.into()),
        (401, r#"{"code":"NOT_AUTHENTICATED"}"#.into()),
    ]);
    let mv = client(&fake);
    let err = mv.me().unwrap_err();
    assert_eq!(err.http_status(), Some(401));
    assert!(!err.is_user_error());
    let rec = fake.finish();
    assert_eq!(rec.len(), 2);
    assert_eq!(rec[0].method, "POST");
    assert_eq!(rec[0].path, "/auth/v1/token");
    assert_eq!(rec[0].auth, None);
    assert_eq!(rec[1].path, "/accounts/v1/accounts/me");
    assert_eq!(rec[1].auth.as_deref(), Some("Bearer t"));
}

#[test]
fn token_is_cached_and_sent_as_bearer() {
    let fake = serve(vec![
        (200, TOKEN_OK.into()),
        (200, "[]".into()),
        (200, "[]".into()),
    ]);
    // Whitespace in the account must be stripped before it goes on the wire.
    let mv = Mullvad::new(Some(" 1234 5678 9012 3456 "), None, Duration::from_secs(2))
        .unwrap()
        .with_base_url(&format!("http://{}", fake.addr));
    assert!(mv.devices().unwrap().is_empty());
    assert!(mv.devices().unwrap().is_empty());
    let rec = fake.finish();
    assert_eq!(rec.len(), 3, "token must be fetched exactly once: {rec:?}");
    assert_eq!(rec[0].body, r#"{"account_number":"1234567890123456"}"#);
    assert_eq!(rec[1].auth.as_deref(), Some("Bearer t"));
    assert_eq!(rec[2].auth.as_deref(), Some("Bearer t"));
}

#[test]
fn bad_account_gives_friendly_error() {
    let fake = serve(vec![(400, r#"{"code":"INVALID_ACCOUNT"}"#.into())]);
    let mv = client(&fake);
    let err = mv.token().unwrap_err();
    assert!(err.is_user_error());
    assert!(err.to_string().contains("rejected"));
    let rec = fake.finish();
    assert_eq!(rec.len(), 1);
}

/// A7/A8: a full account with no explicit eviction target errors out and
/// issues NO delete and NO create.
#[test]
fn full_account_refuses_without_evict() {
    let fake = serve(vec![
        (200, TOKEN_OK.into()),
        (200, devices_json(5)),
        (200, r#"{"max_devices":5}"#.into()),
    ]);
    let mv = client(&fake);
    let err = register_device(&mv, &RegisterOptions::default()).unwrap_err();
    assert!(err.is_user_error());
    let msg = err.to_string();
    assert!(msg.contains("all 5"), "{msg}");
    assert!(msg.contains("d0"), "must list the devices: {msg}");
    assert!(msg.contains("--evict"), "{msg}");
    let rec = fake.finish();
    assert_eq!(rec.len(), 3, "no DELETE/POST may be issued: {rec:?}");
    assert!(rec.iter().all(|r| r.method != "DELETE"));
    assert!(rec.iter().filter(|r| r.method == "POST").count() == 1); // token only
}

#[test]
fn full_account_unconfirmed_evict_is_refused() {
    let fake = serve(vec![
        (200, TOKEN_OK.into()),
        (200, devices_json(5)),
        (200, r#"{"max_devices":5}"#.into()),
    ]);
    let mv = client(&fake);
    let opts = RegisterOptions {
        evict: Some("d2".into()),
        confirmed: false,
        ..Default::default()
    };
    let err = register_device(&mv, &opts).unwrap_err();
    assert!(err.to_string().contains("without --yes"));
    let rec = fake.finish();
    assert_eq!(rec.len(), 3);
    assert!(rec.iter().all(|r| r.method != "DELETE"));
}

#[test]
fn confirmed_evict_deletes_then_creates() {
    let fake = serve(vec![
        (200, TOKEN_OK.into()),
        (200, devices_json(5)),
        (200, r#"{"max_devices":5}"#.into()),
        (204, String::new()),
        (
            200,
            device_json("new", "surgechain", "2026-12-18T00:00:00Z"),
        ),
    ]);
    let mv = client(&fake);
    let opts = RegisterOptions {
        evict: Some("d2".into()),
        confirmed: true,
        ..Default::default()
    };
    let reg = register_device(&mv, &opts).unwrap();
    assert_eq!(reg.device.id, "new");
    // The returned private key must correspond to the returned public key.
    let kp = Keypair::from_base64(&reg.private_key).unwrap();
    assert_eq!(kp.public_base64(), reg.public_key);
    let rec = fake.finish();
    assert_eq!(rec.len(), 5);
    assert_eq!(rec[3].method, "DELETE");
    assert_eq!(rec[3].path, "/accounts/v1/devices/d2");
    assert_eq!(rec[4].method, "POST");
    assert_eq!(rec[4].path, "/accounts/v1/devices");
    assert!(rec[4].body.contains(r#""hijack_dns":false"#));
    assert!(rec[4].body.contains(&reg.public_key));
}

#[test]
fn reuse_rotates_key_without_creating() {
    let devices = format!(
        "[{},{}]",
        device_json("d1", "macbook", "2026-12-01T00:00:00Z"),
        device_json("d2", "phone", "2026-12-02T00:00:00Z")
    );
    let fake = serve(vec![
        (200, TOKEN_OK.into()),
        (200, devices),
        (200, r#"{"max_devices":5}"#.into()),
        (200, device_json("d1", "macbook", "2026-12-01T00:00:00Z")),
    ]);
    let mv = client(&fake);
    let opts = RegisterOptions {
        reuse: Some("macbook".into()),
        ..Default::default()
    };
    let reg = register_device(&mv, &opts).unwrap();
    assert_eq!(reg.device.id, "d1");
    let rec = fake.finish();
    assert_eq!(rec.len(), 4);
    assert_eq!(rec[3].method, "PUT");
    assert_eq!(rec[3].path, "/accounts/v1/devices/d1/pubkey");
    assert!(rec[3].body.contains(&reg.public_key));
    assert!(rec.iter().all(|r| r.method != "DELETE"));
    assert!(rec.iter().filter(|r| r.method == "POST").count() == 1); // token only
}

/// A16: a 409 on create must NOT trigger a second eviction round.
#[test]
fn create_conflict_never_evicts_a16() {
    let fake = serve(vec![
        (200, TOKEN_OK.into()),
        (200, devices_json(1)),
        (200, r#"{"max_devices":5}"#.into()),
        (409, r#"{"code":"MAX_DEVICES_REACHED"}"#.into()),
    ]);
    let mv = client(&fake);
    let err = register_device(&mv, &RegisterOptions::default()).unwrap_err();
    assert!(err.is_user_error());
    assert!(err.to_string().contains("No device was deleted"));
    let rec = fake.finish();
    assert_eq!(rec.len(), 4, "no extra requests after the 409: {rec:?}");
    assert!(rec.iter().all(|r| r.method != "DELETE"));
    assert_eq!(
        rec.iter()
            .filter(|r| r.method == "POST" && r.path == "/accounts/v1/devices")
            .count(),
        1
    );
}

#[test]
fn relays_needs_no_auth_and_parses() {
    let body = r#"{
        "bridge": {"relays": []},
        "locations": {
            "no-osl": {"country":"Norway","city":"Oslo"},
            "se-got": {"country":"Sweden","city":"Gothenburg"}
        },
        "wireguard": {"relays": [
            {"hostname":"no-osl-wg-001","location":"no-osl","active":true,
             "weight":100,"ipv4_addr_in":"193.32.249.66",
             "public_key":"ILp8+0VQ4FxDdczOKPBoCJm4H1kVhL/j0nUO9x5VhFw="},
            {"hostname":"se-got-wg-002","location":"se-got","active":false,
             "ipv4_addr_in":"185.213.154.66",
             "public_key":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="}
        ]}
    }"#;
    let fake = serve(vec![(200, body.into())]);
    let mv = Mullvad::new(None, None, Duration::from_secs(2))
        .unwrap()
        .with_base_url(&format!("http://{}", fake.addr));
    let rl = mv.relays().unwrap();
    assert_eq!(rl.wireguard.relays.len(), 2);
    assert_eq!(rl.locations.len(), 2);
    assert_eq!(rl.locations["no-osl"].city, "Oslo");
    let rec = fake.finish();
    assert_eq!(rec.len(), 1);
    assert_eq!(rec[0].path, "/app/v1/relays");
    assert_eq!(rec[0].auth, None, "relay list must not require a token");
}

#[test]
fn device_id_is_percent_encoded_in_path() {
    let fake = serve(vec![(200, TOKEN_OK.into()), (204, String::new())]);
    let mv = client(&fake);
    mv.delete_device("a/b?c").unwrap();
    let rec = fake.finish();
    assert_eq!(rec[1].method, "DELETE");
    assert_eq!(rec[1].path, "/accounts/v1/devices/a%2Fb%3Fc");
}

#[test]
fn server_error_propagates_as_http_status() {
    let fake = serve(vec![
        (200, TOKEN_OK.into()),
        (500, r#"{"code":"INTERNAL_ERROR"}"#.into()),
    ]);
    let mv = client(&fake);
    let err = mv.devices().unwrap_err();
    assert_eq!(err.http_status(), Some(500));
    assert!(err.to_string().contains("INTERNAL_ERROR"));
    fake.finish();
}

/// Python only raised on >= 400 and then choked on the redirect body;
/// the port treats every non-2xx as an HTTP error and follows nothing.
#[test]
fn redirect_is_an_error_not_followed() {
    let fake = serve(vec![(200, TOKEN_OK.into()), (302, String::new())]);
    let mv = client(&fake);
    let err = mv.devices().unwrap_err();
    assert_eq!(err.http_status(), Some(302));
    let rec = fake.finish();
    assert_eq!(rec.len(), 2, "the redirect must not be followed");
}

#[test]
fn malformed_json_success_is_a_context_error() {
    let fake = serve(vec![
        (200, TOKEN_OK.into()),
        (200, "this is not json".into()),
    ]);
    let mv = client(&fake);
    let err = mv.devices().unwrap_err();
    assert_eq!(err.http_status(), None);
    assert!(err.to_string().contains("invalid JSON"));
    fake.finish();
}

/// A client with a 1 s total timeout, so the stall tests stay fast.
fn impatient_client(fake: &FakeApi) -> Mullvad {
    Mullvad::new(Some(ACCOUNT), None, Duration::from_secs(1))
        .unwrap()
        .with_base_url(&format!("http://{}", fake.addr))
}

/// Field report 2026-12-25: the relay list's headers arrived through
/// NodeMaven but the body read timed out. A GET whose body times out is
/// retried once; the second attempt succeeds.
#[test]
fn get_body_timeout_is_retried_once() {
    let fake = serve_script(vec![
        (200, TOKEN_OK.into(), Stall::None),
        (200, devices_json(2), Stall::Body),
        (200, devices_json(2), Stall::None),
    ]);
    let mv = impatient_client(&fake);
    let devices = mv.devices().expect("the retry must succeed");
    assert_eq!(devices.len(), 2);
    let rec = fake.finish();
    assert_eq!(rec.len(), 3, "token + stalled GET + retried GET:\n{rec:?}");
    assert_eq!(rec[0].method, "POST");
    assert_eq!(rec[1].method, "GET");
    assert_eq!(rec[1].path, "/accounts/v1/devices");
    assert_eq!(rec[2].method, "GET");
    assert_eq!(rec[2].path, "/accounts/v1/devices");
}

/// A write is NEVER retried on a body timeout: a retried device create could
/// register a second device when only the response was lost. Here the token
/// POST stalls and must fail after exactly one attempt.
#[test]
fn post_body_timeout_is_not_retried() {
    let fake = serve_script(vec![(200, TOKEN_OK.into(), Stall::Body)]);
    let mv = impatient_client(&fake);
    let err = mv.token().unwrap_err();
    assert!(err.is_network(), "{err}");
    let rec = fake.finish();
    assert_eq!(rec.len(), 1, "the POST was retried:\n{rec:?}");
    assert_eq!(rec[0].method, "POST");
    assert_eq!(rec[0].path, "/auth/v1/token");
}

/// The cache stores exactly what the API sent, unknown fields included, so
/// `relays_raw` must return the body verbatim (no re-serialization).
#[test]
fn relays_raw_returns_the_body_verbatim() {
    let body = r#"{"wireguard":{"relays":[{"hostname":"no-osl-wg-001","location":"no-osl","active":true,"ipv4_addr_in":"192.0.2.10","public_key":"k","features":{"lwo":{}}}]},"locations":{"no-osl":{"country":"Norway","city":"Oslo"}},"future_field":42}"#;
    let fake = serve(vec![(200, body.into())]);
    let mv = client(&fake);
    let raw = mv.relays_raw().unwrap();
    assert_eq!(raw, body);
    let parsed = surgechain::mullvad::parse_relay_list(&raw).unwrap();
    assert_eq!(parsed.wireguard.relays.len(), 1);
    let rec = fake.finish();
    assert_eq!(rec.len(), 1);
    assert_eq!(rec[0].path, "/app/v1/relays");
    assert!(rec[0].auth.is_none());
}

/// Field report 2026-12-26: the NodeMaven relay retry failed in the SEND
/// phase ("error sending request … operation timed out"), which the old code
/// never retried. A GET whose send phase times out is now retried once; the
/// second attempt succeeds.
#[test]
fn get_send_timeout_is_retried_once() {
    let fake = serve_script(vec![
        (200, TOKEN_OK.into(), Stall::None),
        (200, devices_json(2), Stall::Send),
        (200, devices_json(2), Stall::None),
    ]);
    let mv = impatient_client(&fake);
    let devices = mv.devices().expect("the send-phase retry must succeed");
    assert_eq!(devices.len(), 2);
    let rec = fake.finish();
    assert_eq!(rec.len(), 3, "token + stalled GET + retried GET:\n{rec:?}");
    assert_eq!(rec[0].method, "POST");
    assert_eq!(rec[1].method, "GET");
    assert_eq!(rec[1].path, "/accounts/v1/devices");
    assert_eq!(rec[2].method, "GET");
    assert_eq!(rec[2].path, "/accounts/v1/devices");
}

/// A write is NEVER retried on a send-phase timeout: the request may have
/// been processed and only the response lost. The token POST stalls in the
/// send phase and must fail after exactly one attempt.
#[test]
fn post_send_timeout_is_not_retried() {
    let fake = serve_script(vec![(200, TOKEN_OK.into(), Stall::Send)]);
    let mv = impatient_client(&fake);
    let err = mv.token().unwrap_err();
    assert!(err.is_network(), "{err}");
    let rec = fake.finish();
    assert_eq!(rec.len(), 1, "the POST was retried:\n{rec:?}");
    assert_eq!(rec[0].method, "POST");
    assert_eq!(rec[0].path, "/auth/v1/token");
}

/// `probe_api` sends `Range: bytes=0-0` and reports the 206 + 1 byte the API
/// returns (no 753 KB download), with no auth and no retry.
#[test]
fn probe_api_sends_range_and_reports_206() {
    let fake = serve(vec![(206, "x".into())]);
    let mv = Mullvad::new(None, None, Duration::from_secs(2))
        .unwrap()
        .with_base_url(&format!("http://{}", fake.addr));
    let p = mv.probe_api().unwrap();
    assert_eq!(p.status, 206);
    assert!(p.range_honored);
    assert_eq!(p.body_bytes, 1);
    let rec = fake.finish();
    assert_eq!(rec.len(), 1, "probe must not retry:\n{rec:?}");
    assert_eq!(rec[0].method, "GET");
    assert_eq!(rec[0].path, "/app/v1/relays");
    assert_eq!(rec[0].range.as_deref(), Some("bytes=0-0"));
    assert!(rec[0].auth.is_none());
}

/// When a middlebox strips Range and the API answers 200 with the full body,
/// the probe reports `range_honored = false` and the real byte count.
#[test]
fn probe_api_reports_when_range_is_ignored() {
    let body = "the full relay list would be here";
    let fake = serve(vec![(200, body.into())]);
    let mv = Mullvad::new(None, None, Duration::from_secs(2))
        .unwrap()
        .with_base_url(&format!("http://{}", fake.addr));
    let p = mv.probe_api().unwrap();
    assert_eq!(p.status, 200);
    assert!(!p.range_honored);
    assert_eq!(p.body_bytes, body.len());
    fake.finish();
}

/// A 403 block page is still a reached API (TCP+TLS+HTTP worked): the probe
/// reports the status rather than erroring, so doctor can flag it.
#[test]
fn probe_api_reports_block_page_status_without_erroring() {
    let fake = serve(vec![(403, "blocked".into())]);
    let mv = Mullvad::new(None, None, Duration::from_secs(2))
        .unwrap()
        .with_base_url(&format!("http://{}", fake.addr));
    let p = mv.probe_api().unwrap();
    assert_eq!(p.status, 403);
    assert!(!p.range_honored);
    fake.finish();
}

/// A transport failure (here a send-phase stall) IS an error, and the probe
/// does not retry — doctor wants the honest single-attempt behaviour.
#[test]
fn probe_api_transport_failure_is_an_error_without_retry() {
    let fake = serve_script(vec![(200, "x".into(), Stall::Send)]);
    let mv = Mullvad::new(None, None, Duration::from_secs(1))
        .unwrap()
        .with_base_url(&format!("http://{}", fake.addr));
    let err = mv.probe_api().unwrap_err();
    assert!(err.is_network(), "{err}");
    let rec = fake.finish();
    assert_eq!(rec.len(), 1, "probe must not retry:\n{rec:?}");
    assert_eq!(rec[0].path, "/app/v1/relays");
}

// ── Auto-evict on a full device list (LAST_RUN 2026-12-26) ─────────────────

/// With auto_evict, a full account frees the NEWEST device not used here and
/// then creates — no --yes needed (the warning names the victim).
#[test]
fn auto_evict_frees_newest_then_creates() {
    let fake = serve(vec![
        (200, TOKEN_OK.into()),
        (200, devices_json(5)),
        (200, r#"{"max_devices":5}"#.into()),
        (204, String::new()),
        (
            200,
            device_json("new", "surgechain", "2026-12-18T00:00:00Z"),
        ),
    ]);
    let mv = client(&fake);
    let opts = RegisterOptions {
        auto_evict: true,
        ..Default::default()
    };
    let reg = register_device(&mv, &opts).unwrap();
    assert_eq!(reg.device.id, "new");
    let rec = fake.finish();
    assert_eq!(rec.len(), 5);
    assert_eq!(rec[3].method, "DELETE");
    assert_eq!(
        rec[3].path, "/accounts/v1/devices/d4",
        "d4 is the newest (2026-12-05)"
    );
    assert_eq!(rec[4].method, "POST");
    assert_eq!(rec[4].path, "/accounts/v1/devices");
}

/// The device state.json points at is never auto-evicted — matched by id…
#[test]
fn auto_evict_skips_keep_by_id() {
    let fake = serve(vec![
        (200, TOKEN_OK.into()),
        (200, devices_json(5)),
        (200, r#"{"max_devices":5}"#.into()),
        (204, String::new()),
        (
            200,
            device_json("new", "surgechain", "2026-12-18T00:00:00Z"),
        ),
    ]);
    let mv = client(&fake);
    let opts = RegisterOptions {
        auto_evict: true,
        keep: Some("d4".into()),
        ..Default::default()
    };
    register_device(&mv, &opts).unwrap();
    let rec = fake.finish();
    assert_eq!(rec[3].method, "DELETE");
    assert_eq!(
        rec[3].path, "/accounts/v1/devices/d3",
        "keep=d4 must survive; the next-newest goes"
    );
}

/// …and by name.
#[test]
fn auto_evict_skips_keep_by_name() {
    let fake = serve(vec![
        (200, TOKEN_OK.into()),
        (200, devices_json(5)),
        (200, r#"{"max_devices":5}"#.into()),
        (204, String::new()),
        (
            200,
            device_json("new", "surgechain", "2026-12-18T00:00:00Z"),
        ),
    ]);
    let mv = client(&fake);
    let opts = RegisterOptions {
        auto_evict: true,
        keep: Some("dev4".into()),
        ..Default::default()
    };
    register_device(&mv, &opts).unwrap();
    let rec = fake.finish();
    assert_eq!(rec[3].method, "DELETE");
    assert_eq!(rec[3].path, "/accounts/v1/devices/d3");
}

/// --no-auto-evict (auto_evict=false) restores the old refuse, even with a
/// keep set: nothing is deleted and the error lists the devices.
#[test]
fn auto_evict_off_still_refuses() {
    let fake = serve(vec![
        (200, TOKEN_OK.into()),
        (200, devices_json(5)),
        (200, r#"{"max_devices":5}"#.into()),
    ]);
    let mv = client(&fake);
    let opts = RegisterOptions {
        auto_evict: false,
        keep: Some("d0".into()),
        ..Default::default()
    };
    let err = register_device(&mv, &opts).unwrap_err();
    assert!(err.is_user_error());
    assert!(err.to_string().contains("all 5"));
    let rec = fake.finish();
    assert_eq!(rec.len(), 3);
    assert!(rec.iter().all(|r| r.method != "DELETE"));
}

/// An explicit --evict wins over auto-evict: the NAMED device goes, not the
/// newest, and it still needs --yes.
#[test]
fn explicit_evict_wins_over_auto() {
    let fake = serve(vec![
        (200, TOKEN_OK.into()),
        (200, devices_json(5)),
        (200, r#"{"max_devices":5}"#.into()),
        (204, String::new()),
        (
            200,
            device_json("new", "surgechain", "2026-12-18T00:00:00Z"),
        ),
    ]);
    let mv = client(&fake);
    let opts = RegisterOptions {
        evict: Some("d0".into()),
        confirmed: true,
        auto_evict: true,
        ..Default::default()
    };
    register_device(&mv, &opts).unwrap();
    let rec = fake.finish();
    assert_eq!(rec[3].method, "DELETE");
    assert_eq!(rec[3].path, "/accounts/v1/devices/d0");
}

/// Every slot is the keep device (limit 1): nothing to free, so the
/// actionable error returns and nothing is deleted.
#[test]
fn auto_evict_with_no_candidate_errors() {
    let fake = serve(vec![
        (200, TOKEN_OK.into()),
        (200, devices_json(1)),
        (200, r#"{"max_devices":1}"#.into()),
    ]);
    let mv = client(&fake);
    let opts = RegisterOptions {
        auto_evict: true,
        keep: Some("d0".into()),
        ..Default::default()
    };
    let err = register_device(&mv, &opts).unwrap_err();
    assert!(err.is_user_error());
    assert!(err.to_string().contains("all 1"));
    let rec = fake.finish();
    assert_eq!(rec.len(), 3);
    assert!(rec.iter().all(|r| r.method != "DELETE"));
}

/// Auto-evict fires only when the account is actually full.
#[test]
fn auto_evict_does_nothing_when_slots_free() {
    let fake = serve(vec![
        (200, TOKEN_OK.into()),
        (200, devices_json(2)),
        (200, r#"{"max_devices":5}"#.into()),
        (
            200,
            device_json("new", "surgechain", "2026-12-18T00:00:00Z"),
        ),
    ]);
    let mv = client(&fake);
    let opts = RegisterOptions {
        auto_evict: true,
        ..Default::default()
    };
    let reg = register_device(&mv, &opts).unwrap();
    assert_eq!(reg.device.id, "new");
    let rec = fake.finish();
    assert_eq!(rec.len(), 4);
    assert!(rec.iter().all(|r| r.method != "DELETE"));
    assert_eq!(rec[3].method, "POST");
}

fn dev(id: &str, name: &str, created: Option<&str>) -> Device {
    let created = created
        .map(|c| format!(r#","created":"{c}""#))
        .unwrap_or_default();
    serde_json::from_str(&format!(r#"{{"id":"{id}","name":"{name}"{created}}}"#)).unwrap()
}

/// Selection only: newest dated wins, undated sorts after dated, keep is
/// excluded by id or name, and an empty/all-keep list yields nothing.
#[test]
fn auto_evict_target_ranking_and_keep() {
    let ds = vec![
        dev("a", "old", Some("2026-12-01T00:00:00Z")),
        dev("b", "newest", Some("2026-12-05T00:00:00Z")),
        dev("c", "undated", None),
    ];
    assert_eq!(auto_evict_target(&ds, None).unwrap().id, "b");
    assert_eq!(auto_evict_target(&ds, Some("b")).unwrap().id, "a");
    assert_eq!(auto_evict_target(&ds, Some("newest")).unwrap().id, "a");
    assert!(auto_evict_target(&[], None).is_none());
    assert!(auto_evict_target(&ds[1..2], Some("b")).is_none());
}

/// Equal (or missing) created stamps cannot be ranked: the id breaks the tie
/// deterministically, so two runs pick the same victim.
#[test]
fn auto_evict_target_tie_breaks_by_id() {
    let ds = vec![
        dev("z", "same", Some("2026-12-05T00:00:00Z")),
        dev("a", "same2", Some("2026-12-05T00:00:00Z")),
    ];
    assert_eq!(auto_evict_target(&ds, None).unwrap().id, "a");
    let du = vec![dev("z", "x", None), dev("a", "y", None)];
    assert_eq!(auto_evict_target(&du, None).unwrap().id, "a");
}
