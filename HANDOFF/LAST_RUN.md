make sure to add it for later run that i will build the binery on the mac so don't create the rust binery there with the hope of giving it to me, i will built it on my macos

the last time we were having trouble to reach am.i.mullvad.net might be related to DNS resolver on macos

-------

your previous run was cut off when you were doing these:
[

All 245 tests pass, clippy clean; fmt wants two asserts wrapped.︆ Fixing and pushing:
Run commandfmt fix, commit, push
Shell
 src/surge/mod.rs |  8 ++------
 tests/surge.rs   | 10 ++++++++--
 2 files changed, 10 insertions(+), 8 deletions(-)
To https://github.com/ParsaFakhar/SurgeChain.git
   5ba573e..702ab6c  main -> main
702ab6c1ad41951edf4789ab6c9f245cbcffbbebf662b8c7f89a84c56f317d4a	refs/heads/main
702ab6c1ad41951edf4789ab6c9f245cbcffbbebf662b8c7f89a84c56f317d4a
cargo fmt also touched src/surge/mod.rs — checking nothing was left uncommitted:
Ran 2 commands
Tree clean and pushed.︂ Re-running checks, then a functional dry-run smoke of --dns-fallback:
Ran 2 commands
Build done — running the dry-run smoke test of the new flag while tests compile:
Run commandDry-run smoke: --dns-fallback on/off
Shell
exit=0
25:# --dns-fallback: the system resolvers answer CONCURRENTLY with the tunnel
29:dns-server = 10.64.0.1, system
48:dns-server  = 10.64.0.1
exit=0
0
state-dir-empty=2
Smoke test confirms the flag works end-to-end: [General] gets , system, WireGuard section stays tunnel-only,︇ default off, dry-run still inert.︈ Awaiting the check suite:
Ran 2 commands
While waiting, checking whether config init (saved setup flags) should also carry dns_fallback:
Ran 4 commands
The config workflow needs dns_fallback too (booleans can only be turned on via saved config).︍ Checking checks6 and existing config tests:
Ran 3 commands
Run commandchecks6 result and config tests
Shell
    Finished `release` profile [optimized] target(s) in 27.45s
142:mod tests {
tests/setup_dry_run.rs:31:        .arg("--install-service")
142:mod tests {
143-    use super::*;
144-
145-    fn sample() -> Config {
146-        Config {
147-            mullvad_account: Some("1234567890123456".into()),
148-            nm_user: Some("name_domain_com".into()),
149-            nm_pass: Some("hunter2".into()),
150-            location: Some("UK".into()),
151-            isp: Some("bt".into()),
152-            mullvad_location: Some("Norway/Oslo".into()),
153-            conf: Some("~/Test.conf".into()),
154-            tcp_ports: Some("443,80,5001".into()),
155-            proxy_name: None,
156-            install_service: Some(true),
157-        }
158-    }
159-
160-    #[test]
161-    fn round_trips_through_disk_at_0600() {
162-        let dir = std::env::temp_dir().join(format!(
Run commandConfig unit tests
Shell
    #[test]
    fn round_trips_through_disk_at_0600() {
        let dir = std::env::temp_dir().join(format!(
            "surgechain-cfg-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let p = save(&dir, &sample()).unwrap();
        let back = load(&dir).unwrap().unwrap();
        assert_eq!(back, sample());
        assert_eq!(mode_of(&p).map(|m| m & 0o777), Some(0o600));
        assert!(!is_world_readable(&p));
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn missing_file_is_none_not_an_error() {
        let dir = std::env::temp_dir().join("surgechain-cfg-does-not-exist-xyz");
        let _ = std::fs::remove_dir_all(&dir);
        assert!(load(&dir).unwrap().is_none());
        assert_eq!(load_or_default(&dir), Config::default());
    }
    #[test]
    fn unknown_keys_and_partial_files_are_tolerated() {
        let dir =
            std::env::temp_dir().join(format!("surgechain-cfg-partial-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(file(&dir), br#"{"location":"UK","future_key":1}"#).unwrap();
        let c = load(&dir).unwrap().unwrap();
        assert_eq!(c.location.as_deref(), Some("UK"));
        assert_eq!(c.nm_user, None);
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn masking_hides_only_the_password() {
        let m = masked(&sample());
        assert_eq!(m.nm_pass.as_deref(), Some("***"));
        assert_eq!(m.nm_user, sample().nm_user);
        let text = serde_json::to_string(&m).unwrap();
        assert!(!text.contains("hunter2"));
    }
    #[test]
    fn clear_reports_whether_it_removed_anything() {
        let dir = std::env::temp_dir().join(format!("surgechain-cfg-clear-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(!clear(&dir).unwrap());
        save(&dir, &Config::default()).unwrap();
        assert!(clear(&dir).unwrap());
        assert!(!clear(&dir).unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
Run commandPoll checks6

]