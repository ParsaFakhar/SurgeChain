//! `surgechain install`: the binary must end up on PATH without the user
//! typing a full path, and re-running it must not stack PATH lines.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use tempfile::TempDir;

fn run(home: &Path, shell: &str, args: &[&str]) -> Output {
    run_bin(
        Path::new(env!("CARGO_BIN_EXE_surgechain")),
        home,
        shell,
        args,
    )
}

fn run_bin(bin: &Path, home: &Path, shell: &str, args: &[&str]) -> Output {
    Command::new(bin)
        .arg("install")
        .arg("--state-dir")
        .arg(home.join("state"))
        .args(args)
        .env("HOME", home)
        .env("SHELL", shell)
        // The sandbox may be root; the guard is for real desktops.
        .env("SURGECHAIN_ALLOW_ROOT", "1")
        .output()
        .expect("spawn surgechain install")
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

#[test]
fn a_temp_dir_gets_the_binary_and_a_p_zshrc_line_once() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();
    let dir = home.join("bin");

    let first = run(home, "/bin/zsh", &["--dir", dir.to_str().unwrap()]);
    assert_eq!(first.status.code(), Some(0), "{}", text(&first));
    let out = text(&first);
    assert!(out.contains("copied to"), "{out}");
    assert!(out.contains("PATH: added"), "{out}");

    let installed = dir.join("surgechain");
    assert_eq!(
        fs::read(&installed).unwrap(),
        fs::read(env!("CARGO_BIN_EXE_surgechain")).unwrap()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&installed).unwrap().permissions().mode() & 0o777,
            0o755
        );
    }

    let rc = home.join(".zshrc");
    let rc_text = fs::read_to_string(&rc).unwrap();
    assert_eq!(
        rc_text.matches("# >>> surgechain >>>").count(),
        1,
        "{rc_text}"
    );
    assert!(
        rc_text.contains(&format!("export PATH=\"{}:$PATH\"", dir.display())),
        "{rc_text}"
    );

    // Second run, now through the installed copy (what the user will do):
    // no second copy, no second PATH line.
    let second = run_bin(
        &installed,
        home,
        "/bin/zsh",
        &["--dir", dir.to_str().unwrap()],
    );
    assert_eq!(second.status.code(), Some(0), "{}", text(&second));
    let out = text(&second);
    assert!(out.contains("already installed"), "{out}");
    assert!(out.contains("is already in"), "{out}");
    assert_eq!(
        fs::read_to_string(&rc)
            .unwrap()
            .matches("# >>> surgechain >>>")
            .count(),
        1
    );
}

#[test]
fn the_plist_directory_is_reused_instead_of_churning_the_install() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();
    let dir = home.join("bin");
    fs::create_dir_all(&dir).unwrap();
    // A plist that already runs ~/bin/surgechain: install must copy *there*.
    let plist = home.join("Library/LaunchAgents/net.surgechain.udp2tcp.plist");
    fs::create_dir_all(plist.parent().unwrap()).unwrap();
    fs::write(
        &plist,
        format!(
            "<plist version=\"1.0\"><dict><key>ProgramArguments</key><array><string>{}</string><string>bridge</string></array><key>KeepAlive</key><true/></dict></plist>",
            dir.join("surgechain").display()
        ),
    )
    .unwrap();

    let out = run(home, "/bin/bash", &["--no-path"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert!(dir.join("surgechain").exists(), "{}", text(&out));
    // --no-path must not create a rc file, and must say how to add it.
    assert!(!home.join(".bash_profile").exists());
    assert!(text(&out).contains("not on PATH"), "{}", text(&out));
}

#[test]
fn dry_run_writes_nothing() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();
    let dir = home.join("bin");
    let out = run(
        home,
        "/bin/zsh",
        &["--dir", dir.to_str().unwrap(), "--dry-run"],
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert!(!dir.exists());
    assert!(!home.join(".zshrc").exists());
    assert!(
        text(&out).contains("dry run: nothing was written"),
        "{}",
        text(&out)
    );
}

fn run_with_path(home: &Path, shell: &str, args: &[&str], path: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_surgechain"))
        .arg("install")
        .arg("--state-dir")
        .arg(home.join("state"))
        .args(args)
        .env("HOME", home)
        .env("SHELL", shell)
        .env("PATH", path)
        .env("SURGECHAIN_ALLOW_ROOT", "1")
        .output()
        .expect("spawn surgechain install")
}

/// The 2026-12-28 field report: an older copy earlier on PATH kept running
/// after a fresh install, so every "fixed" command ran old code. install must
/// overwrite the winning copy when it can write its directory.
#[test]
#[cfg(unix)]
fn install_overwrites_the_copy_that_shadows_it_on_path() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();
    let shadow = home.join("oldbin");
    fs::create_dir_all(&shadow).unwrap();
    let old = shadow.join("surgechain");
    fs::write(&old, b"stale build").unwrap();
    fs::set_permissions(&old, fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!("{}:{}", shadow.display(), std::env::var("PATH").unwrap());

    let out = run_with_path(home, "/bin/zsh", &["--no-path"], &path);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let t = text(&out);
    assert!(t.contains("earlier on PATH"), "{t}");
    assert_eq!(
        fs::read(&old).unwrap(),
        fs::read(env!("CARGO_BIN_EXE_surgechain")).unwrap(),
        "the shadowing copy must now hold the new build"
    );
}

/// An explicit --dir is respected (no silent redirect), but the shadow is
/// still reported so the user knows plain `surgechain` runs the old copy.
#[test]
#[cfg(unix)]
fn an_explicit_dir_is_respected_and_the_shadow_is_reported() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();
    let shadow = home.join("oldbin");
    fs::create_dir_all(&shadow).unwrap();
    let old = shadow.join("surgechain");
    fs::write(&old, b"stale build").unwrap();
    fs::set_permissions(&old, fs::Permissions::from_mode(0o755)).unwrap();
    let target = home.join("newbin");
    let path = format!("{}:{}", shadow.display(), std::env::var("PATH").unwrap());

    let out = run_with_path(
        home,
        "/bin/zsh",
        &["--dir", target.to_str().unwrap(), "--no-path"],
        &path,
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let t = text(&out);
    assert!(t.contains("KEEP running"), "{t}");
    assert!(target.join("surgechain").exists(), "{t}");
    assert_eq!(fs::read(&old).unwrap(), b"stale build", "shadow untouched");
}

/// Keep the helper honest: the destination resolution must not depend on the
/// test binary already living in a directory this process can write to.
#[allow(dead_code)]
fn bin_dir() -> PathBuf {
    Path::new(env!("CARGO_BIN_EXE_surgechain"))
        .parent()
        .unwrap()
        .to_path_buf()
}
