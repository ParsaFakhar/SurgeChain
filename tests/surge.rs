//! Surge profile merge tests (audit A1/A2 regression pins).
//!
//! Pure string merging plus real filesystem permission/backup checks in
//! tempdirs. The legacy fixture is the repo's own (redacted) Python-generated
//! Test.conf — the exact shape a user's existing profile will have.

use std::fs;
use std::os::unix::fs::PermissionsExt;

use surgechain::surge::{
    merge_profile, remove_managed, render_full, write_profile, ProfileParams, MARKER_CLOSE,
    MARKER_OPEN,
};
use surgechain::util::fs::mode_of;

fn params() -> ProfileParams {
    ProfileParams {
        relay_hostname: "no-osl-wg-002".into(),
        relay_ipv4: "176.125.235.72".into(),
        relay_tcp_port: 443,
        relay_public_key: "IhhpKphSFWpwja1P4HBctZ367G3Q53EgdeFGZro29Tc=".into(),
        wg_private_key: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=".into(),
        wg_self_ip: "10.69.122.190".into(),
        wg_self_ip_v6: "fc00:bbbb:bbbb:bb01::6:7abd".into(),
        wg_device_id: "real-device".into(),
        nm_proxy_name: "NodeMaven-GB".into(),
        nm_username: "user@example.com-country-gb-sid-0000000000000".into(),
        nm_password: "test-password".into(),
        nm_country_label: "UK".into(),
        ..Default::default()
    }
}

const USER_PROFILE: &str = "\
# My precious profile
[General]
loglevel = notify
dns-server = 223.5.5.5
ipv6 = true
tun-excluded-routes = 192.168.0.0/16, 10.0.0.0/8
skip-proxy = 127.0.0.1

[Proxy]
MyOwnProxy = http, 1.2.3.4, 8080
Other = trojan, example.com, 443, password=xyz

[Proxy Group]
Auto = url-test, MyOwnProxy, Other, url=http://www.gstatic.com/generate_204

[Rule]
DOMAIN-SUFFIX,example.com,MyOwnProxy
IP-CIDR,10.0.0.0/8,DIRECT,no-resolve
FINAL,MyOwnProxy

[Host]
example.com = 1.2.3.4

[URL Rewrite]
^http://old http://new 302
";

/// Body of a section (header excluded), up to the next section header.
fn section_body<'a>(text: &'a str, name: &str) -> &'a str {
    let header = format!("[{name}]");
    let start = text
        .find(&header)
        .unwrap_or_else(|| panic!("no section {name}"));
    let rest = &text[start + header.len()..];
    match rest.find("\n[") {
        Some(i) => &rest[..i + 1],
        None => rest,
    }
}

fn count(hay: &str, needle: &str) -> usize {
    hay.match_indices(needle).count()
}

fn count_key(hay: &str, key: &str) -> usize {
    hay.lines()
        .filter(|l| {
            let t = l.trim();
            !t.starts_with('#')
                && t.split_once('=')
                    .map(|(k, _)| k.trim() == key)
                    .unwrap_or(false)
        })
        .count()
}

#[test]
fn new_file_renders_a_complete_profile() {
    let out = render_full(&params()).unwrap();
    for s in [
        "[General]",
        "[Proxy]",
        "[WireGuard mullvad]",
        "[Rule]",
        "dns-server = 10.64.0.1",
        "ipv6 = false",
        "tun-excluded-routes = 176.125.235.72/32",
        "Mullvad = wireguard, section-name=mullvad",
        "NodeMaven-GB = socks5, gate.nodemaven.com, 1080",
        "udp-relay=true, underlying-proxy=Mullvad, block-quic=adaptive",
        "private-key = AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
        "endpoint = 127.0.0.1:51820, keepalive = 25",
        "IP-CIDR,176.125.235.72/32,DIRECT,no-resolve",
        "PROCESS-NAME,/Applications/Google Chrome.app/,NodeMaven-GB,include-children",
        "PROCESS-NAME,/Applications/Thunderbird.app/,NodeMaven-GB,include-children",
        "FINAL,Mullvad",
        MARKER_OPEN,
    ] {
        assert!(out.contains(s), "missing: {s}");
    }
    assert!(!out.contains("DRY-RUN"));
}

/// `--dns-fallback` is opt-in and [General]-only: Surge queries all servers
/// concurrently, so the tunnel's own DNS section must stay tunnel-only.
#[test]
fn dns_fallback_adds_system_only_to_general() {
    let mut p = params();
    p.dns_fallback = true;
    let out = render_full(&p).unwrap();
    let general = section_body(&out, "General");
    assert!(
        general.contains("dns-server = 10.64.0.1, system"),
        "{general}"
    );
    assert_eq!(count_key(general, "dns-server"), 1);
    let wg = section_body(&out, "WireGuard mullvad");
    assert!(wg.contains("dns-server  = 10.64.0.1"), "{wg}");
    assert!(
        !wg.contains("system"),
        "tunnel DNS must stay tunnel-only: {wg}"
    );

    // Default off: no ", system" anywhere, no fallback comment.
    let out = render_full(&params()).unwrap();
    assert!(!out.contains(", system"));
    assert!(!out.contains("--dns-fallback"));

    // A second merge with the flag on is still idempotent.
    let once = merge_profile(&out, &p).unwrap();
    let twice = merge_profile(&once, &p).unwrap();
    assert_eq!(once, twice);
    assert_eq!(count_key(&twice, "dns-server"), 2); // General + WireGuard
}

#[test]
fn unrelated_settings_survive_byte_for_byte() {
    let p = params();
    let out = merge_profile(USER_PROFILE, &p).unwrap();
    // Every user line except the three tool-related [General] keys must
    // survive verbatim (those are taken over / merged by design).
    for line in USER_PROFILE.lines() {
        let t = line.trim();
        if t.starts_with("dns-server")
            || t.starts_with("ipv6")
            || t.starts_with("tun-excluded-routes")
        {
            continue;
        }
        assert!(out.contains(line), "user line destroyed: {line:?}");
    }
    // The taken-over keys appear exactly once inside [General], managed.
    // count_key (exact key): the guard adds encrypted-dns-server / ipv6-vif,
    // which contain "dns-server" / "ipv6" as substrings.
    let general = section_body(&out, "General");
    assert_eq!(count_key(general, "dns-server"), 1);
    assert!(general.contains("dns-server = 10.64.0.1"));
    assert_eq!(count_key(general, "ipv6"), 1);
    assert!(general.contains("ipv6 = false"));
    // Unrelated sections untouched.
    for s in [
        "[Proxy Group]",
        "[Host]",
        "[URL Rewrite]",
        "MyOwnProxy = http, 1.2.3.4, 8080",
    ] {
        assert!(out.contains(s), "missing {s}");
    }
}

#[test]
fn second_merge_is_byte_identical() {
    let p = params();
    let once = merge_profile(USER_PROFILE, &p).unwrap();
    let twice = merge_profile(&once, &p).unwrap();
    assert_eq!(once, twice, "merge is not idempotent");
    // Also from a fresh render and from the legacy fixture.
    let full = render_full(&p).unwrap();
    assert_eq!(merge_profile(&full, &p).unwrap(), full);
}

#[test]
fn legacy_python_template_is_taken_over_without_duplicates() {
    let legacy = include_str!("../legacy/Test.conf");
    let p = params(); // same relay + proxy name as the fixture
    let out = merge_profile(legacy, &p).unwrap();
    assert_eq!(count(&out, "Mullvad = wireguard"), 1);
    assert_eq!(count(&out, "[WireGuard mullvad]"), 1);
    assert_eq!(count(&out, "NodeMaven-GB = socks5"), 1);
    assert_eq!(count(&out, "FINAL,Mullvad"), 1);
    assert_eq!(
        count(&out, "IP-CIDR,176.125.235.72/32,DIRECT,no-resolve"),
        1
    );
    assert_eq!(
        count(
            &out,
            "PROCESS-NAME,/Applications/Google Chrome.app/,NodeMaven-GB"
        ),
        1
    );
    assert_eq!(
        count(
            &out,
            "PROCESS-NAME,/Applications/Thunderbird.app/,NodeMaven-GB"
        ),
        1,
        "Thunderbird rule duplicated on re-render"
    );
    assert_eq!(
        count_key(&out, "tun-excluded-routes"),
        1,
        "route line duplicated"
    );
    let general = section_body(&out, "General");
    assert_eq!(count_key(general, "dns-server"), 1);
    // And idempotent on the legacy shape too.
    assert_eq!(merge_profile(&out, &p).unwrap(), out);
}

#[test]
fn user_tun_excluded_routes_are_merged_not_replaced() {
    let p = params();
    let out = merge_profile(USER_PROFILE, &p).unwrap();
    assert!(out.contains("tun-excluded-routes = 192.168.0.0/16, 10.0.0.0/8, 176.125.235.72/32"));
    assert_eq!(count_key(&out, "tun-excluded-routes"), 1);
    // Re-merge must not append the route twice.
    let twice = merge_profile(&out, &p).unwrap();
    assert_eq!(
        count(&twice, "176.125.235.72/32\n"),
        count(&out, "176.125.235.72/32\n")
    );
    assert_eq!(twice, out);
}

#[test]
fn rotation_updates_managed_lines_and_appends_new_route() {
    let mut p = params();
    let first = merge_profile(USER_PROFILE, &p).unwrap();
    p.relay_ipv4 = "193.32.249.66".into();
    p.relay_hostname = "no-osl-wg-001".into();
    let second = merge_profile(&first, &p).unwrap();
    assert!(second.contains("IP-CIDR,193.32.249.66/32,DIRECT,no-resolve"));
    assert!(!second.contains("IP-CIDR,176.125.235.72/32,DIRECT,no-resolve"));
    assert_eq!(count(&second, "[WireGuard mullvad]"), 1);
    // The old /32 stays in the user's merged route line (harmless residue,
    // documented limitation — it is a Mullvad relay IP, excluded from the VIF).
    assert!(second.contains("176.125.235.72/32, 193.32.249.66/32"));
    assert_eq!(merge_profile(&second, &p).unwrap(), second);
}

#[test]
fn user_final_rule_is_preserved_and_ours_comes_after() {
    let p = params();
    let out = merge_profile(USER_PROFILE, &p).unwrap();
    let user_final = out.find("FINAL,MyOwnProxy").expect("user FINAL destroyed");
    let our_final = out.find("FINAL,Mullvad").expect("managed FINAL missing");
    assert!(user_final < our_final);
}

#[test]
fn remove_managed_leaves_the_users_profile() {
    let p = params();
    let merged = merge_profile(USER_PROFILE, &p).unwrap();
    let removed = remove_managed(&merged, &p).unwrap();
    assert!(!removed.contains(MARKER_OPEN));
    assert!(!removed.contains("[WireGuard mullvad]"));
    assert!(!removed.contains("Mullvad = wireguard"));
    assert!(!removed.contains("FINAL,Mullvad"));
    assert!(!removed.contains("NodeMaven-GB"));
    for s in [
        "MyOwnProxy = http, 1.2.3.4, 8080",
        "FINAL,MyOwnProxy",
        "[Host]",
        "[URL Rewrite]",
        "[Proxy Group]",
        "skip-proxy = 127.0.0.1",
    ] {
        assert!(removed.contains(s), "lost user line: {s}");
    }
    // The relay route is stripped back out of the user's line.
    assert!(removed.contains("tun-excluded-routes = 192.168.0.0/16, 10.0.0.0/8"));
    assert!(!removed.contains("176.125.235.72"));
}

#[test]
fn write_profile_creates_0600_backs_up_and_never_widens() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("Test.conf");
    let p = params();

    // New file: 0600, no backup.
    let bak = write_profile(&path, &p).unwrap();
    assert!(bak.is_none());
    assert_eq!(mode_of(&path), Some(0o600));
    let first = fs::read_to_string(&path).unwrap();

    // A 0644 file (Python's A2 bug widened to this) is narrowed, backed up.
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    let bak = write_profile(&path, &p).unwrap().expect("backup missing");
    assert_eq!(mode_of(&path), Some(0o600));
    assert_eq!(fs::read_to_string(&bak).unwrap(), first);
    assert_eq!(mode_of(&bak), Some(0o644), "backup keeps the original mode");

    // A 0600 file stays 0600; content is the idempotent merge.
    let bak2 = write_profile(&path, &p).unwrap().unwrap();
    assert_eq!(mode_of(&path), Some(0o600));
    assert_ne!(bak, bak2, "backups must not clobber each other");
    assert_eq!(fs::read_to_string(&path).unwrap(), first);

    // No temp files left behind.
    let leftovers: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with('.'))
        .collect();
    assert!(leftovers.is_empty(), "temp file leaked: {leftovers:?}");
}

#[test]
fn dry_run_note_is_conditional() {
    let mut p = params();
    p.wg_device_id = "dry-run".into();
    assert!(render_full(&p).unwrap().contains("DRY-RUN SAMPLE"));
    p.wg_device_id = "real".into();
    assert!(!render_full(&p).unwrap().contains("DRY-RUN"));
}

#[test]
fn crlf_user_lines_keep_their_endings() {
    let crlf = USER_PROFILE.replace('\n', "\r\n");
    let out = merge_profile(&crlf, &params()).unwrap();
    assert!(out.contains("MyOwnProxy = http, 1.2.3.4, 8080\r\n"));
    assert!(out.contains("FINAL,MyOwnProxy\r\n"));
    assert!(out.contains("tun-excluded-routes = 192.168.0.0/16, 10.0.0.0/8, 176.125.235.72/32\r\n"));
}

#[test]
fn missing_sections_are_created_and_preamble_kept() {
    let out = merge_profile("# hello\n", &params()).unwrap();
    assert!(out.contains("# hello\n"));
    for s in ["[General]", "[Proxy]", "[WireGuard mullvad]", "[Rule]"] {
        assert!(out.contains(s), "missing {s}");
    }
    // A file without a trailing newline still merges cleanly.
    let out2 = merge_profile("# no newline at eof", &params()).unwrap();
    assert!(out2.contains("# no newline at eof\n"));
    assert!(out2.ends_with('\n'));
}

// ── Slice 42: recovery from an unterminated managed block ──────────────────
// Field report 2026-12-28: Surge rewrote the profile on save/activate and
// dropped a closing marker; `relay` then refused to rewrite and the chain
// dead-ended. write_profile must rebuild from the newest balanced backup.

#[test]
fn unterminated_live_block_rebuilds_from_the_newest_clean_backup() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("Test.conf");
    // User content outside the managed blocks must survive the recovery.
    fs::write(&path, "[General]\nuser-setting = keep-me\n").unwrap();
    let mut p = params();
    write_profile(&path, &p).unwrap();
    p.relay_hostname = "no-osl-wg-003".into();
    write_profile(&path, &p).unwrap(); // leaves a clean .bak of version 1

    // Surge drops a closing marker on save.
    let live = fs::read_to_string(&path).unwrap();
    let corrupted = live.replacen(MARKER_CLOSE, "# <<< marker lost", 1);
    assert_ne!(live, corrupted);
    fs::write(&path, &corrupted).unwrap();

    let mut p2 = params();
    p2.relay_hostname = "se-got-wg-004".into();
    p2.relay_ipv4 = "185.213.154.68".into();
    let bak = write_profile(&path, &p2)
        .unwrap()
        .expect("the corrupted live file must still be backed up");
    assert_eq!(
        fs::read_to_string(&bak).unwrap(),
        corrupted,
        "the corrupted file is preserved for the user's own edits"
    );
    let out = fs::read_to_string(&path).unwrap();
    assert!(out.contains("se-got-wg-004"), "new params must win");
    assert!(
        out.contains("user-setting = keep-me"),
        "user content must be rebuilt from the backup"
    );
    assert_eq!(count(&out, MARKER_OPEN), count(&out, MARKER_CLOSE));
}

#[test]
fn legacy_takeover_output_has_strictly_alternating_markers() {
    // Regression: the Rule block used to be inserted INSIDE the WireGuard
    // region appended at EOF (next_header counted the region's internal
    // header), producing nested opens that Surge could mangle on save.
    let legacy = include_str!("../legacy/Test.conf");
    let out = merge_profile(legacy, &params()).unwrap();
    let mut in_block = false;
    for l in out.lines() {
        let t = l.trim();
        if t == MARKER_OPEN {
            assert!(!in_block, "nested managed open:\n{out}");
            in_block = true;
        } else if t == MARKER_CLOSE {
            assert!(in_block, "stray managed close:\n{out}");
            in_block = false;
        }
    }
    assert!(!in_block, "unterminated managed block:\n{out}");
}

#[test]
fn a_missing_mid_file_close_is_refused_not_swallowed() {
    // The first block's close is dropped; a later block's close would
    // "balance" the raw marker count. Merging must refuse, never silently
    // strip the user's lines between the blocks.
    let good = render_full(&params()).unwrap();
    let bad = good.replacen(MARKER_CLOSE, "# <<< marker lost", 1);
    assert_ne!(good, bad);
    let err = merge_profile(&bad, &params()).unwrap_err();
    assert!(err.to_string().contains("unterminated"), "{err}");
}

#[test]
fn unterminated_live_block_without_a_clean_backup_still_refuses() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("Test.conf");
    let bad = format!("[General]\n{MARKER_OPEN}\ndns-server = 10.64.0.1\n");
    fs::write(&path, &bad).unwrap();
    let err = write_profile(&path, &params()).unwrap_err();
    assert!(err.to_string().contains("unterminated"), "{err}");
    assert_eq!(
        fs::read_to_string(&path).unwrap(),
        bad,
        "a refusal must not touch the file"
    );
}

#[test]
fn a_newer_corrupt_backup_is_skipped_for_an_older_clean_one() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("Test.conf");
    let clean = format!("user-line = older\n{}", render_full(&params()).unwrap());
    fs::write(path.with_file_name("Test.conf.bak-20200101-000000"), &clean).unwrap();
    let newer_corrupt = format!("user-line = newer\n{MARKER_OPEN}\n[General]\n");
    fs::write(
        path.with_file_name("Test.conf.bak-20300101-000000"),
        &newer_corrupt,
    )
    .unwrap();
    fs::write(&path, &newer_corrupt).unwrap(); // the live file is corrupt too
    write_profile(&path, &params()).unwrap();
    let out = fs::read_to_string(&path).unwrap();
    assert!(
        out.contains("user-line = older"),
        "must rebuild from the older CLEAN backup, not the newer corrupt one"
    );
    assert!(!out.contains("user-line = newer"));
}

#[test]
fn a_balanced_live_file_merges_normally_even_with_corrupt_backups() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("Test.conf");
    fs::write(&path, "live-edit = keep\n").unwrap();
    write_profile(&path, &params()).unwrap();
    fs::write(
        path.with_file_name("Test.conf.bak-20300101-000000"),
        format!("{MARKER_OPEN}\n"),
    )
    .unwrap();
    let live = fs::read_to_string(&path).unwrap();
    write_profile(&path, &params()).unwrap();
    let out = fs::read_to_string(&path).unwrap();
    assert!(out.contains("live-edit = keep"));
    assert_eq!(out, live, "idempotent merge — recovery must not fire");
}

// ── Slice 50: leak guard (DNS + WebRTC UDP ride the residential exit) ──────

#[test]
fn leak_guard_renders_general_keys_and_doh_rule_before_final() {
    let out = render_full(&params()).unwrap();
    let general = section_body(&out, "General");
    for key in [
        "udp-policy-not-supported-behaviour = REJECT",
        "hijack-dns = *:53",
        "encrypted-dns-server = https://8.8.8.8/dns-query",
        "encrypted-dns-follow-outbound-mode = true",
        "icmp-forwarding = false",
        "ipv6-vif = auto",
    ] {
        assert!(general.contains(key), "missing from [General]: {key}");
    }
    // The tunnel resolver and the v6 switch stay as before.
    assert!(general.contains("dns-server = 10.64.0.1"));
    assert!(general.contains("ipv6 = false"));
    let rule = section_body(&out, "Rule");
    let doh = rule.find("PROTOCOL,DOH,NodeMaven-GB").expect("DOH rule");
    let fin = rule.find("FINAL,Mullvad").expect("FINAL");
    assert!(doh < fin, "PROTOCOL,DOH must precede FINAL:\n{rule}");
    // No resolved gate IPs in these params -> no [Host] pin.
    assert!(!out.contains("gate.nodemaven.com = "));
}

#[test]
fn no_leak_guard_restores_the_pre_slice50_rendering() {
    let mut p = params();
    p.leak_guard = false;
    let out = render_full(&p).unwrap();
    for key in [
        "udp-policy-not-supported-behaviour",
        "hijack-dns",
        "encrypted-dns-server",
        "encrypted-dns-follow-outbound-mode",
        "icmp-forwarding",
        "ipv6-vif",
        "PROTOCOL,DOH",
        "Leak guard",
    ] {
        assert!(!out.contains(key), "opt-out must drop: {key}");
    }
    assert!(out.contains("dns-server = 10.64.0.1"));
    assert!(out.contains("FINAL,Mullvad"));
    assert_eq!(merge_profile(&out, &p).unwrap(), out);
}

#[test]
fn host_pin_merges_into_the_users_host_section_and_strips_cleanly() {
    let mut p = params();
    p.nm_host_ips = vec!["203.0.113.7".into(), "203.0.113.8".into()];
    let out = merge_profile(USER_PROFILE, &p).unwrap();
    assert!(out.contains("gate.nodemaven.com = 203.0.113.7, 203.0.113.8"));
    // The user's own [Host] entry survives, and the pin lands in [Host].
    assert!(out.contains("example.com = 1.2.3.4"));
    let host = section_body(&out, "Host");
    assert!(host.contains("gate.nodemaven.com = "));
    assert!(host.contains("example.com = 1.2.3.4"));
    // Idempotent, and a second merge does not duplicate the pin.
    let twice = merge_profile(&out, &p).unwrap();
    assert_eq!(twice, out);
    assert_eq!(count(&twice, "gate.nodemaven.com = "), 1);
    // remove_managed strips the pin but keeps the user's entry.
    let removed = remove_managed(&out, &p).unwrap();
    assert!(!removed.contains("gate.nodemaven.com = "));
    assert!(removed.contains("example.com = 1.2.3.4"));
}

#[test]
fn host_pin_is_omitted_without_ips_or_with_an_ip_literal_host() {
    let mut p = params();
    assert!(!render_full(&p).unwrap().contains("gate.nodemaven.com = "));
    p.nm_host_ips = vec!["203.0.113.7".into()];
    p.nm_host = "198.51.100.9".into();
    assert!(!render_full(&p).unwrap().contains("198.51.100.9 = "));
    p.nm_host = "gate.nodemaven.com".into();
    p.leak_guard = false;
    assert!(!render_full(&p).unwrap().contains("gate.nodemaven.com = "));
}

#[test]
fn guard_and_pin_survive_a_legacy_takeover_idempotently() {
    let legacy = include_str!("../legacy/Test.conf");
    let mut p = params();
    p.nm_host_ips = vec!["203.0.113.7".into()];
    let out = merge_profile(legacy, &p).unwrap();
    assert_eq!(count(&out, "PROTOCOL,DOH,NodeMaven-GB"), 1);
    assert_eq!(count(&out, "gate.nodemaven.com = 203.0.113.7"), 1);
    assert_eq!(merge_profile(&out, &p).unwrap(), out);
}

#[test]
fn http_mode_adds_a_socks5_udp_sibling_and_stun_rule_idempotently() {
    let mut p = params();
    p.nm_transport = surgechain::nodemaven::Transport::Http;
    p.nm_port = 8080;
    let out = render_full(&p).unwrap();
    // The main policy is http (no udp-relay); the sibling is socks5 with it.
    assert!(
        out.contains("NodeMaven-GB = http, gate.nodemaven.com, 8080"),
        "{out}"
    );
    assert!(
        out.contains("NodeMaven-GB-UDP = socks5, gate.nodemaven.com, 1080"),
        "{out}"
    );
    assert!(out.contains("PROTOCOL,STUN,NodeMaven-GB-UDP"), "{out}");
    // STUN comes before the process rules so WebRTC rides the sibling, not
    // the UDP-less http policy.
    let stun = out.find("PROTOCOL,STUN").unwrap();
    let chrome = out
        .find("PROCESS-NAME,/Applications/Google Chrome.app/")
        .unwrap();
    assert!(stun < chrome, "STUN rule must precede the process rules");
    // Idempotent re-render: exactly one sibling and one STUN rule.
    let again = merge_profile(&out, &p).unwrap();
    assert_eq!(count(&again, "NodeMaven-GB-UDP = socks5"), 1);
    assert_eq!(count(&again, "PROTOCOL,STUN,NodeMaven-GB-UDP"), 1);
    assert_eq!(again, out);
}

#[test]
fn socks5_mode_has_no_udp_sibling_or_stun_rule() {
    let out = render_full(&params()).unwrap();
    assert!(!out.contains("NodeMaven-GB-UDP"), "{out}");
    assert!(!out.contains("PROTOCOL,STUN"), "{out}");
    assert!(out.contains("NodeMaven-GB = socks5"), "{out}");
    assert!(out.contains("udp-relay=true"), "{out}");
}
