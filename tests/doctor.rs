//! `doctor` must catch the deployment traps that cost field sessions:
//! a plist from the Python era, a plist whose binary moved, and - the one that
//! wastes the most time - `~/bin/surgechain` left over from the previous run
//! after `cargo build` produced a new one. `--fix` has to actually replace it,
//! not just say so.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use tempfile::TempDir;

fn home_plist(home: &Path) -> PathBuf {
    home.join("Library/LaunchAgents/net.surgechain.udp2tcp.plist")
}

fn write_plist(home: &Path, program: &str, state_dir: &str) {
    let path = home_plist(home);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let text = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>net.surgechain.udp2tcp</string>
  <key>ProgramArguments</key>
  <array>
    <string>{program}</string>
    <string>bridge</string>
    <string>--state-dir</string>
    <string>{state_dir}</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ProcessType</key><string>Background</string>
  <key>ThrottleInterval</key><integer>10</integer>
</dict>
</plist>
"#
    );
    fs::write(path, text).unwrap();
}

fn doctor(home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_surgechain"))
        .arg("doctor")
        .args(args)
        .env("HOME", home)
        // The harness may run as root in a container; the guard is for desktops.
        .env("SURGECHAIN_ALLOW_ROOT", "1")
        .output()
        .expect("spawn surgechain")
}

/// Make a file look like it came from an earlier run, so "installed is newer
/// than the binary asking" does not apply (that case is a different finding).
fn age(path: &Path) {
    let ok = Command::new("touch")
        .args(["-t", "202001010000", path.to_str().unwrap()])
        .status()
        .unwrap()
        .success();
    assert!(ok, "touch -t failed");
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

#[test]
fn a_forgotten_copy_after_a_rebuild_is_reported_and_replaced() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();
    let installed = home.join("bin/surgechain");
    fs::create_dir_all(installed.parent().unwrap()).unwrap();
    fs::write(&installed, b"previous run's build").unwrap();
    age(&installed);
    write_plist(
        home,
        installed.to_str().unwrap(),
        home.join(".surgechain").to_str().unwrap(),
    );

    let before = doctor(home, &[]);
    assert_eq!(before.status.code(), Some(2), "{}", text(&before));
    let out = text(&before);
    assert!(out.contains("different build"), "{out}");
    assert!(out.contains("rebuilt but never copied"), "{out}");
    assert_eq!(fs::read(&installed).unwrap(), b"previous run's build");

    let bin = Path::new(env!("CARGO_BIN_EXE_surgechain"));
    let fixed = doctor(home, &["--fix", "--from", bin.to_str().unwrap()]);
    assert_eq!(fixed.status.code(), Some(0), "{}", text(&fixed));
    assert_eq!(fs::read(&installed).unwrap(), fs::read(bin).unwrap());
    // 0755, so launchd can exec it.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&installed).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755);
    }

    // And a second run is quiet: the repair is verified, not assumed.
    let again = doctor(home, &[]);
    assert_eq!(again.status.code(), Some(0), "{}", text(&again));
    assert!(
        text(&again).contains("deployment matches"),
        "{}",
        text(&again)
    );
}

#[test]
fn a_python_era_plist_is_repointed_at_the_rust_binary() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();
    let state = home.join(".surgechain");
    write_plist(
        home,
        "/Users/u/Downloads/SurgeChain/surgechain.py",
        state.to_str().unwrap(),
    );

    let before = doctor(home, &[]);
    assert_eq!(before.status.code(), Some(2), "{}", text(&before));
    assert!(text(&before).contains("Python script"), "{}", text(&before));

    let fixed = doctor(home, &["--fix"]);
    assert_eq!(fixed.status.code(), Some(0), "{}", text(&fixed));

    let plist = fs::read_to_string(home_plist(home)).unwrap();
    assert!(!plist.contains("surgechain.py"), "{plist}");
    assert!(
        plist.contains(&format!(
            "<string>{}</string>",
            Path::new(env!("CARGO_BIN_EXE_surgechain"))
                .canonicalize()
                .unwrap()
                .display()
        )),
        "{plist}"
    );
    assert!(plist.contains("<key>KeepAlive</key><true/>"), "{plist}");
}

#[test]
fn a_plist_pointing_into_target_is_repointed_even_if_the_plist_is_valid() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();
    let state = home.join(".surgechain");
    let ghost = home.join("build/target/release/surgechain");
    write_plist(home, ghost.to_str().unwrap(), state.to_str().unwrap());

    let before = doctor(home, &[]);
    assert_eq!(before.status.code(), Some(2), "{}", text(&before));
    assert!(
        text(&before).contains("does not exist"),
        "{}",
        text(&before)
    );

    let fixed = doctor(home, &["--fix"]);
    assert_eq!(fixed.status.code(), Some(0), "{}", text(&fixed));
    let plist = fs::read_to_string(home_plist(home)).unwrap();
    assert!(!plist.contains("build/target"), "{plist}");
}

#[test]
fn a_state_dir_drift_is_reported_but_a_clean_fresh_tree_is_not() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();

    // Fresh checkout: no plist, no state - a note, not a failure.
    let fresh = doctor(home, &[]);
    assert_eq!(fresh.status.code(), Some(0), "{}", text(&fresh));
    assert!(
        text(&fresh).contains("no LaunchAgent yet"),
        "{}",
        text(&fresh)
    );

    // A plist that sends launchd to another state dir means `verify` and the
    // shim use different keys, which looks exactly like a broken handshake.
    let state = home.join(".surgechain");
    write_plist(home, "/nope/surgechain", "/tmp/somewhere-else");
    let drift = doctor(home, &[]);
    let out = text(&drift);
    assert_eq!(drift.status.code(), Some(2), "{out}");
    assert!(out.contains("--state-dir"), "{out}");
    assert!(out.contains("does not exist"), "{out}");

    let fixed = doctor(home, &["--fix"]);
    assert_eq!(fixed.status.code(), Some(0), "{}", text(&fixed));
    let plist = fs::read_to_string(home_plist(home)).unwrap();
    assert!(
        plist.contains(&format!("<string>{}</string>", state.display())),
        "{plist}"
    );
}

/// The 2026-12-28 field report: plain `surgechain` ran an older copy earlier
/// on PATH while the agent had the fresh build. doctor must name the shadow.
#[test]
#[cfg(unix)]
fn doctor_names_the_copy_that_shadows_the_install_on_path() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();
    let shadow = home.join("oldbin");
    fs::create_dir_all(&shadow).unwrap();
    let fake = shadow.join("surgechain");
    fs::write(&fake, b"stale build").unwrap();
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!("{}:{}", shadow.display(), std::env::var("PATH").unwrap());

    let out = Command::new(env!("CARGO_BIN_EXE_surgechain"))
        .arg("doctor")
        .env("HOME", home)
        .env("PATH", &path)
        .env("SURGECHAIN_ALLOW_ROOT", "1")
        .output()
        .expect("spawn surgechain doctor");
    let t = text(&out);
    assert!(t.contains("first on PATH"), "{t}");
    assert!(t.contains(&shadow.display().to_string()), "{t}");
}
