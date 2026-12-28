//! Is the deployment launchd runs the binary you just built?
//!
//! Three failure modes have each cost a whole field session, and every one of
//! them presents as a network fault:
//!
//! * the plist still points at `surgechain.py` (a pre-Rust install),
//! * it points at a path that moved (`cargo clean`, a re-clone, `~/bin` moved),
//! * it points at a *copy* that was never refreshed after `cargo build`
//!   (`~/bin/surgechain` from the previous run). launchd then keeps a healthy
//!   job alive that runs stale code, and `verify [1/3]` fails on a shim that
//!   "is running" but does not implement the fix you just built.
//!
//! Plus the shim-specific two: a job that is "loaded" but not running, and a
//! *second* `surgechain bridge` from an earlier run holding udp/51820, which
//! makes the agent's own bridge fail to bind every 10 s.
//!
//! Split deliberately: [`inspect`] is pure (paths in, findings out, no side
//! effects), [`apply`] performs exactly one repair, [`audit`] glues them to
//! `doctor --fix` and re-inspects afterwards so the fix is verified, not
//! assumed. Only the launchctl/lsof half is macOS-specific; the file half runs
//! (and is tested) everywhere.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use crate::crypto::hash::blake2s;
use crate::service;
use crate::state;
use crate::util::fs::{write_atomic, MODE_PUBLIC};
use crate::{log, Error, Result, VERSION};

/// Mode a binary launchd must be able to exec.
pub const MODE_EXEC: u32 = 0o755;

/// What the plist says, parsed without a plist dependency.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Facts {
    pub args: Vec<String>,
    pub program: Option<String>,
    pub state_dir: Option<String>,
    pub keep_alive: bool,
    pub throttle: Option<i64>,
}

/// The value after `<key>key</key>`, as text: `<string>`, `<integer>` or `<true/>`.
fn after_key<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let tag = format!("<key>{key}</key>");
    let at = text.find(&tag)? + tag.len();
    Some(&text[at..])
}

fn scalar(text: &str, key: &str) -> Option<String> {
    let rest = after_key(text, key)?.trim_start();
    if let Some(r) = rest.strip_prefix("<string>") {
        let end = r.find("</string>")?;
        return Some(xml_unescape(&r[..end]));
    }
    if let Some(r) = rest.strip_prefix("<integer>") {
        let end = r.find("</integer>")?;
        return Some(r[..end].trim().to_string());
    }
    if rest.starts_with("<true/>") {
        return Some("true".into());
    }
    if rest.starts_with("<false/>") {
        return Some("false".into());
    }
    None
}

fn strings_in_array(text: &str, key: &str) -> Vec<String> {
    let Some(rest) = after_key(text, key) else {
        return Vec::new();
    };
    let Some(end) = rest.find("</array>") else {
        return Vec::new();
    };
    let block = &rest[..end];
    let mut out = Vec::new();
    let mut at = 0usize;
    while let Some(open) = block[at..].find("<string>") {
        let start = at + open + "<string>".len();
        let Some(close) = block[start..].find("</string>") else {
            break;
        };
        out.push(xml_unescape(&block[start..start + close]));
        at = start + close + "</string>".len();
    }
    out
}

fn xml_unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// Parse the LaunchAgent plist. Tolerant on purpose: a hand-edited or
/// half-written plist must produce findings, not an error.
pub fn parse(text: &str) -> Facts {
    let args = strings_in_array(text, "ProgramArguments");
    let program = args.first().cloned();
    let mut state_dir = None;
    for (i, a) in args.iter().enumerate() {
        if a == "--state-dir" {
            state_dir = args.get(i + 1).cloned();
        } else if let Some(v) = a.strip_prefix("--state-dir=") {
            state_dir = Some(v.to_string());
        }
    }
    Facts {
        program,
        state_dir,
        keep_alive: scalar(text, "KeepAlive").as_deref() == Some("true"),
        throttle: scalar(text, "ThrottleInterval").and_then(|v| v.parse().ok()),
        args,
    }
}

/// Everything a repair needs to know. `source` is the binary that *should* be
/// deployed: the running executable, or `doctor --fix --from <path>`.
pub struct Ctx<'a> {
    pub plist: Option<&'a Path>,
    pub state_dir: &'a Path,
    pub source: &'a Path,
    pub macos: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// Overwrite `target` with `source` (same name, different bytes).
    Replace { target: PathBuf },
    /// Re-render the plist from `source` + `state_dir`.
    RewritePlist,
    /// There is no plist at all, but a state file says there should be one.
    InstallPlist,
    /// The job is not loaded / not running although its plist is fine.
    Restart,
    /// A second process holds the shim's UDP port.
    Kill { pid: u32 },
    /// Regenerate the managed sections of the Surge profile from `state.json`.
    RewriteProfile,
    /// Tighten a file mode.
    Chmod { path: PathBuf, mode: u32 },
    /// Nothing safe to do automatically: the *installed* copy is newer than the
    /// binary doing the asking, so the advice is to run that one.
    Advice,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    pub kind: Kind,
    /// What is wrong, one line.
    pub what: String,
    /// Why it matters / what the fix will do.
    pub detail: String,
}

#[derive(Debug, Default)]
pub struct Report {
    pub problems: Vec<Problem>,
    pub notes: Vec<String>,
    pub ok: Vec<String>,
}

/// The values a profile must carry to belong to the current state.
pub struct Expected<'a> {
    pub private_key: &'a str,
    pub self_ip: &'a str,
    pub peer_key: &'a str,
    pub shim_port: u16,
}

/// `key = value` inside the profile (top-level of a section).
fn profile_field<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines().find_map(|line| {
        let (k, v) = line.split_once('=')?;
        (k.trim() == key).then_some(v.trim())
    })
}

/// `key = value` inside the one-line `peer = (...)` tuple.
fn peer_value(text: &str, key: &str) -> Option<String> {
    let line = text.lines().find(|l| {
        let t = l.trim_start();
        t.starts_with("peer ") || t.starts_with("peer=")
    })?;
    let at = line.find(key)? + key.len();
    let rest = line[at..].trim_start().strip_prefix('=')?.trim_start();
    let end = rest.find([',', ')']).unwrap_or(rest.len());
    Some(rest[..end].trim().to_string())
}

/// Why a profile cannot work with the current state, in plain words.
///
/// The profile is the one artifact that is edited by hand as well as generated,
/// so the comparison is narrow on purpose: the private key, the device IP, the
/// relay's public key and the shim endpoint. Anything else is the user's
/// business; these four mean the handshake cannot succeed.
pub fn profile_drift(text: &str, want: &Expected) -> Vec<String> {
    let mut out = Vec::new();
    let section = format!("[WireGuard {}]", crate::WG_SECTION_NAME);
    if !text.contains(&section) {
        out.push(format!("no {section} section"));
        return out;
    }
    if let Some(v) = profile_field(text, "private-key") {
        if v != want.private_key {
            // Never print the key itself.
            out.push("a different private key".into());
        }
    }
    if let Some(v) = profile_field(text, "self-ip") {
        if v != want.self_ip {
            out.push(format!("self-ip {v} (state: {})", want.self_ip));
        }
    }
    if let Some(v) = peer_value(text, "public-key") {
        if v != want.peer_key {
            out.push("a different relay public key".into());
        }
    }
    if let Some(v) = peer_value(text, "endpoint") {
        let want_ep = format!("127.0.0.1:{}", want.shim_port);
        if v != want_ep {
            out.push(format!("endpoint {v} (state: {want_ep})"));
        }
    }
    out
}

fn home() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}

fn same_path(a: &Path, b: &Path) -> bool {
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => a == b,
    }
}

/// uid that owns `p` (unix). A root-owned plist is unreadable by the user's
/// launchd, so this is a finding even when its contents look right.
#[cfg(unix)]
fn owner(p: &Path) -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(p).ok().map(|m| m.uid())
}

#[cfg(not(unix))]
fn owner(_p: &Path) -> Option<u32> {
    None
}

fn is_symlink(p: &Path) -> bool {
    fs::symlink_metadata(p)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
}

/// BLAKE2s of a file, hex. `None` when it cannot be read (missing, no
/// permission) - callers treat that as "cannot prove it is the same build".
pub fn digest(p: &Path) -> Option<String> {
    let bytes = fs::read(p).ok()?;
    Some(hex(&blake2s(&bytes)))
}

fn modified(p: &Path) -> Option<SystemTime> {
    fs::metadata(p).and_then(|m| m.modified()).ok()
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn fmt_time(t: SystemTime) -> String {
    let dt: chrono::DateTime<chrono::Local> = t.into();
    dt.format("%Y-%m-%d %H:%M").to_string()
}

fn human_size(n: u64) -> String {
    if n >= 1_048_576 {
        format!("{:.1} MB", n as f64 / 1_048_576.0)
    } else {
        format!("{} kB", n / 1024)
    }
}

/// Is `a` strictly newer than `b`? Missing timestamps answer `false`.
fn newer_than(a: &Path, b: &Path) -> bool {
    match (modified(a), modified(b)) {
        (Some(x), Some(y)) => x > y,
        _ => false,
    }
}

/// "path (2026-12-24 10:20, 5.1 MB, 1a2b3c4d)" - enough to tell two builds apart.
fn describe(p: &Path, d: Option<&str>) -> String {
    let md = fs::metadata(p).ok();
    let size = md.as_ref().map(|m| m.len()).unwrap_or(0);
    let when = md
        .and_then(|m| m.modified().ok())
        .map(fmt_time)
        .unwrap_or_else(|| "missing".into());
    let short = d
        .map(|h| h.chars().take(8).collect::<String>())
        .unwrap_or_else(|| "?".into());
    format!("{} ({when}, {}, {short})", p.display(), human_size(size))
}

fn resolve_state_dir(s: Option<&str>) -> Option<PathBuf> {
    match s {
        Some(v) => Some(state::expand_tilde(v)),
        None => home().map(|h| h.join(".surgechain")),
    }
}

/// Inspect the deployment. No side effects: same input, same report.
pub fn inspect(ctx: &Ctx) -> Report {
    let mut r = Report::default();

    // PATH shadowing is independent of the plist: plain `surgechain` may run
    // an older copy earlier on PATH while this binary and the agent are newer
    // (field report 2026-12-28 — every "fixed" command ran old code). Check it
    // first so it is reported even on a fresh checkout with no LaunchAgent.
    if let Some(first) = crate::install::first_on_path() {
        if !same_path(&first, ctx.source) {
            let agent_prog = ctx
                .plist
                .and_then(|p| fs::read_to_string(p).ok())
                .and_then(|t| parse(&t).program);
            let agent_differs = agent_prog
                .as_deref()
                .map(|p| !same_path(Path::new(p), &first))
                .unwrap_or(true);
            if agent_differs {
                r.notes.push(format!(
                    "plain `surgechain` runs {} (first on PATH) - not this binary ({}) nor the \
                     agent's copy. An older install shadows them; install the newest build over \
                     it (`./target/release/surgechain install`) or remove the stale copy",
                    first.display(),
                    ctx.source.display()
                ));
            }
        }
    }

    let Some(plist) = ctx.plist else {
        r.notes.push("no plist path (HOME is unset?)".into());
        return r;
    };
    if !plist.exists() {
        if state::state_path(ctx.state_dir).exists() {
            r.problems.push(Problem {
                kind: Kind::InstallPlist,
                what: format!("no LaunchAgent at {}", plist.display()),
                detail: "a state file exists, so the shim should be installed - nothing is \
                         running it, which is why udp/51820 is refused"
                    .into(),
            });
        } else {
            r.notes.push(format!(
                "no LaunchAgent yet ({}); `setup` installs one",
                plist.display()
            ));
        }
        return r;
    }

    let text = match fs::read_to_string(plist) {
        Ok(t) => t,
        Err(e) => {
            r.problems.push(Problem {
                kind: Kind::RewritePlist,
                what: format!("cannot read {}", plist.display()),
                detail: format!("{e}; re-run `surgechain service install`"),
            });
            return r;
        }
    };
    let facts = parse(&text);

    if let (Some(owner), Some(me)) = (owner(plist), crate::doctor::current_uid()) {
        if owner != me {
            r.problems.push(Problem {
                kind: Kind::RewritePlist,
                what: format!(
                    "{} is owned by uid {owner}, not you (uid {me})",
                    plist.display()
                ),
                detail: "your launchd cannot read a root-owned plist, so the job silently \
                         never starts; rewriting it as you fixes both"
                    .into(),
            });
        }
    }

    match facts.program.as_deref() {
        None => r.problems.push(Problem {
            kind: Kind::RewritePlist,
            what: "the plist has no ProgramArguments".into(),
            detail: "launchd has nothing to exec".into(),
        }),
        Some(p) if p.ends_with(".py") || p.contains("surgechain.py") || p.contains("/python") => {
            r.problems.push(Problem {
                kind: Kind::RewritePlist,
                what: format!("the LaunchAgent still runs the Python script ({p})"),
                detail: format!(
                    "this binary is {VERSION}; the agent must run it, not surgechain.py"
                ),
            })
        }
        Some(p) => {
            let target = PathBuf::from(p);
            if is_symlink(&target) {
                match (digest(&target), digest(ctx.source)) {
                    (Some(a), Some(b)) if a == b => {
                        r.ok.push(format!("the agent runs {p} (symlink to this build)"))
                    }
                    _ => r.problems.push(Problem {
                        kind: Kind::RewritePlist,
                        what: format!("the agent runs {p}, a symlink to another build"),
                        detail: "doctor will not replace a symlink; it repoints the plist at this \
                                 binary"
                            .into(),
                    }),
                }
            } else if same_path(&target, ctx.source) {
                r.ok.push(format!("the agent runs this exact binary ({VERSION})"));
            } else if !target.exists() {
                r.problems.push(Problem {
                    kind: Kind::RewritePlist,
                    what: format!("the agent runs {p}, which does not exist"),
                    detail: "the binary moved or `cargo clean` removed it; the plist is repointed \
                             at this one"
                        .into(),
                });
            } else {
                let (have, mine) = (digest(&target), digest(ctx.source));
                if have.is_some() && have == mine {
                    r.ok.push(format!(
                        "the installed copy {} is byte-identical to this binary",
                        target.display()
                    ));
                } else if newer_than(&target, ctx.source) {
                    // Replacing here would *downgrade* the agent: the copy it
                    // runs is newer than the one asking. Say so instead.
                    r.problems.push(Problem {
                        kind: Kind::Advice,
                        what: "the agent runs a newer build than this binary".into(),
                        detail: format!(
                            "{} vs {} - you are running the older copy; use `doctor --fix \
                             --from {}` (or just run that binary) instead",
                            describe(&target, have.as_deref()),
                            describe(ctx.source, mine.as_deref()),
                            target.display()
                        ),
                    });
                } else {
                    r.problems.push(Problem {
                        kind: Kind::Replace {
                            target: target.clone(),
                        },
                        what: "the agent runs a different build than this binary".into(),
                        detail: format!(
                            "{} vs {} - the 'rebuilt but never copied' trap: launchd keeps \
                             running the old code",
                            describe(&target, have.as_deref()),
                            describe(ctx.source, mine.as_deref())
                        ),
                    });
                }
            }
        }
    }

    // The agent's directory is rarely on PATH, which is why `surgechain`
    // itself reads as "command not found" in a fresh shell.
    if let Some(prog) = facts.program.as_deref() {
        if let Some(dir) = Path::new(prog).parent() {
            if dir.is_absolute() && !crate::install::on_path(dir) {
                r.notes.push(format!(
                    "{} is not on PATH: plain `surgechain` will not be found - run \
                     `surgechain install`",
                    dir.display()
                ));
            }
        }
    }

    // The state dir the agent is told to use must be the one being inspected.
    match resolve_state_dir(facts.state_dir.as_deref()) {
        Some(p) if same_path(&p, ctx.state_dir) => {}
        Some(p) => r.problems.push(Problem {
            kind: Kind::RewritePlist,
            what: format!("the plist passes --state-dir {}", p.display()),
            detail: format!(
                "this run inspects {}: two different state.json files, so `verify` and the shim \
                 disagree about the keys",
                ctx.state_dir.display()
            ),
        }),
        None => {}
    }

    if !facts.keep_alive {
        r.problems.push(Problem {
            kind: Kind::RewritePlist,
            what: "KeepAlive is not set in the plist".into(),
            detail: "nothing respawns the shim if it dies".into(),
        });
    }

    inspect_profile(ctx, &mut r);

    if ctx.macos {
        inspect_service(ctx, &mut r);
    }
    r
}

/// Does the Surge profile still describe the device/relay in `state.json`?
fn inspect_profile(ctx: &Ctx, r: &mut Report) {
    let Ok(s) = state::load(ctx.state_dir) else {
        return;
    };
    let Some(conf) = s.conf_path.as_deref() else {
        return;
    };
    let path = state::expand_tilde(conf);
    if !path.exists() {
        r.problems.push(Problem {
            kind: Kind::RewriteProfile,
            what: format!(
                "the Surge profile recorded in state.json is gone ({})",
                path.display()
            ),
            detail: "Surge still loads its own copy, which nothing updates; `--fix` writes it \
                     again from state.json"
                .into(),
        });
        return;
    }
    let Ok(text) = fs::read_to_string(&path) else {
        return;
    };
    let want = Expected {
        private_key: &s.wireguard.private_key,
        self_ip: &s.wireguard.self_ip,
        peer_key: &s.relay.public_key,
        shim_port: s.bridge.listen_port,
    };
    let drift = profile_drift(&text, &want);
    if drift.is_empty() {
        r.ok.push(format!(
            "the Surge profile matches state.json ({})",
            path.display()
        ));
    } else {
        r.problems.push(Problem {
            kind: Kind::RewriteProfile,
            what: format!(
                "the Surge profile {} belongs to a different device/relay",
                path.display()
            ),
            detail: format!(
                "{} - the handshake cannot succeed. `--fix` regenerates the managed sections \
                 from state.json, keeps your own rules, and writes a .bak",
                drift.join("; ")
            ),
        });
    }
}

fn inspect_service(ctx: &Ctx, r: &mut Report) {
    let port = state::load(ctx.state_dir)
        .map(|s| s.bridge.listen_port)
        .unwrap_or(crate::DEFAULT_LOCAL_UDP);
    let log_path = ctx.state_dir.join("bridge.log");

    let Some(job) = service::job_facts() else {
        r.notes
            .push("launchctl did not answer; the service state is unverified".into());
        return;
    };
    if !job.loaded {
        r.problems.push(Problem {
            kind: Kind::Restart,
            what: "the LaunchAgent is not loaded".into(),
            detail: "`service status` would say 'not loaded'; the job is bootstrapped from its \
                     plist"
                .into(),
        });
        return;
    }

    // Ask both sources: launchd knows the job, lsof knows the socket. Neither
    // alone can tell "loaded but dead" from "running but not bound".
    let listener = service::shim_listening(port);
    match (&listener, job.pid) {
        (Some(who), Some(jpid)) => match service::listener_pid(who) {
            Some(lpid) if lpid != jpid => r.problems.push(Problem {
                kind: Kind::Kill { pid: lpid },
                what: format!("pid {lpid} holds udp/{port}, but the agent's pid is {jpid}"),
                detail: "a `bridge` from an earlier run; the agent's own bridge cannot bind and \
                         KeepAlive crash-loops every 10 s"
                    .into(),
            }),
            Some(_) => r.ok.push(format!("shim: udp/{port} listening ({who})")),
            None => r.notes.push(format!("shim: udp/{port} listening ({who})")),
        },
        (Some(who), None) => r.notes.push(format!(
            "shim: udp/{port} listening ({who}); launchctl reported no pid"
        )),
        (None, Some(jpid)) => r.problems.push(Problem {
            kind: Kind::Restart,
            what: format!("the agent is running (pid {jpid}) but udp/{port} is not bound"),
            detail: format!("the bridge died or never bound; see {}", log_path.display()),
        }),
        (None, None) => {
            let state = job.state.clone().unwrap_or_else(|| "?".into());
            let exit = job
                .last_exit
                .map(|c| c.to_string())
                .unwrap_or_else(|| "?".into());
            r.problems.push(Problem {
                kind: Kind::Restart,
                what: format!(
                    "the job is loaded but not running (state {state}, last exit code {exit})"
                ),
                detail: format!("see {}", log_path.display()),
            });
        }
    }
}

fn print_report(r: &Report) {
    for n in &r.notes {
        log::info(format!("  · {n}"));
    }
    for o in &r.ok {
        log::ok(o);
    }
    for p in &r.problems {
        log::warn(format!("  {} — {}", p.what, p.detail));
    }
}

/// Last `n` lines of the bridge log, for the failure message. Never fatal.
pub fn tail_log(path: &Path, n: usize) -> Vec<String> {
    let Ok(bytes) = fs::read(path) else {
        return Vec::new();
    };
    let start = bytes.len().saturating_sub(4096);
    let text = String::from_utf8_lossy(&bytes[start..]);
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    lines[lines.len().saturating_sub(n)..]
        .iter()
        .map(|s| s.to_string())
        .collect()
}

/// `doctor --fix` for the deployment: inspect, repair, inspect again.
pub fn audit(state_dir: &Path, fix: bool, from: Option<&Path>) -> Result<i32> {
    let plist = service::plist_path().ok();
    let source = match from {
        Some(p) => fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf()),
        None => {
            let exe = std::env::current_exe()
                .map_err(|e| Error::with_source("locating the current binary", e))?;
            fs::canonicalize(&exe).unwrap_or(exe)
        }
    };
    if !source.exists() {
        return Err(Error::user(format!(
            "{} does not exist; --from needs a built surgechain",
            source.display()
        )));
    }
    let ctx = Ctx {
        plist: plist.as_deref(),
        state_dir,
        source: &source,
        macos: cfg!(target_os = "macos"),
    };

    log::step(format!(
        "deployment: launchd should run {} ({VERSION})",
        source.display()
    ));
    let before = inspect(&ctx);
    print_report(&before);
    if before.problems.is_empty() {
        log::ok("  deployment matches: the agent runs this build");
        return Ok(0);
    }
    if !fix {
        log::info("");
        log::info("  repair all of the above with:  surgechain doctor --fix");
        log::info("  (copies this binary over the stale one, rewrites the plist, restarts the");
        log::info("   agent, and stops a shim left over from an earlier run)");
        return Ok(2);
    }

    for p in &before.problems {
        if let Err(e) = apply(p, &ctx) {
            log::error(format!("  {}: {e}", p.what));
        }
    }

    // Verify the repair instead of assuming it: launchd needs ~1 s to bind.
    if ctx.macos {
        std::thread::sleep(Duration::from_millis(900));
    }
    let after = inspect(&ctx);
    if after.problems.is_empty() {
        log::ok("  repaired: the deployment now matches this build");
        return Ok(0);
    }
    log::warn("  still wrong after the repair:");
    for p in &after.problems {
        log::warn(format!("  {} — {}", p.what, p.detail));
    }
    let tail = tail_log(&state_dir.join("bridge.log"), 6);
    if !tail.is_empty() {
        log::info(format!(
            "  last lines of {}:",
            state_dir.join("bridge.log").display()
        ));
        for line in tail {
            log::line(format!("  │ {line}"));
        }
    }
    Ok(1)
}

/// Perform exactly one repair. Idempotent: running it twice is harmless.
pub fn apply(p: &Problem, ctx: &Ctx) -> Result<()> {
    match &p.kind {
        Kind::Replace { target } => {
            install_binary(ctx.source, target)?;
            log::ok(format!(
                "  replaced {} with {}",
                target.display(),
                ctx.source.display()
            ));
            // The job is still running the old image: launchd execs once.
            if ctx.macos {
                service::ctl("restart", ctx.state_dir)?;
                log::ok("  restarted the agent so it execs the new binary");
            }
        }
        Kind::RewritePlist | Kind::InstallPlist => {
            let plist = ctx
                .plist
                .ok_or_else(|| Error::context("no plist path; HOME is unset?"))?;
            write_plist(ctx.source, ctx.state_dir, plist)?;
            log::ok(format!(
                "  wrote {} -> {}",
                plist.display(),
                ctx.source.display()
            ));
            if ctx.macos {
                service::reload_plist(ctx.state_dir)?;
            }
        }
        Kind::Restart => {
            if ctx.macos {
                if service::ctl("restart", ctx.state_dir).is_err() {
                    service::ctl("install", ctx.state_dir)?;
                }
                log::ok("  restarted the agent");
            } else {
                log::debug("  (not macOS: no agent to restart)");
            }
        }
        Kind::RewriteProfile => {
            crate::commands::rewrite_profile(ctx.state_dir)?;
        }
        Kind::Kill { pid } => {
            stop_stale(*pid)?;
            log::ok(format!("  stopped the stale shim (pid {pid})"));
        }
        Kind::Advice => {
            log::info(format!("  nothing done: {}", p.detail));
        }
        Kind::Chmod { path, mode } => {
            set_mode(path, *mode)?;
            log::ok(format!("  chmod {mode:o} {}", path.display()));
        }
    }
    Ok(())
}

/// Copy `from` over `to`, atomically, 0755. Refuses anything not called
/// `surgechain`, so a tampered plist cannot make this overwrite a system file.
pub fn install_binary(from: &Path, to: &Path) -> Result<()> {
    if to.file_name().and_then(|s| s.to_str()) != Some("surgechain") {
        return Err(Error::user(format!(
            "refusing to overwrite {}: it is not named 'surgechain'",
            to.display()
        )));
    }
    let bytes =
        fs::read(from).map_err(|e| Error::with_source(format!("reading {}", from.display()), e))?;
    write_atomic(to, &bytes, MODE_EXEC)?;
    Ok(())
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .map_err(|e| Error::with_source(format!("chmod {}", path.display()), e))
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) -> Result<()> {
    Ok(())
}

/// SIGTERM one pid, but only after `ps` confirms it is a surgechain process.
///
/// Public because `service::ensure` hits the same orphan on the `verify` path.
pub fn stop_stale(pid: u32) -> Result<()> {
    if !service::process_named(pid, "surgechain") {
        return Err(Error::user(format!(
            "pid {pid} is not a surgechain process; refusing to signal it"
        )));
    }
    let status = std::process::Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .map_err(|e| Error::with_source("running kill", e))?;
    if !status.success() {
        return Err(Error::user(format!("kill -TERM {pid} failed")));
    }
    std::thread::sleep(Duration::from_millis(400));
    Ok(())
}

fn write_plist(exe: &Path, state_dir: &Path, plist: &Path) -> Result<()> {
    let log_path = state_dir.join("bridge.log");
    let text = service::render_plist(
        &exe.to_string_lossy(),
        &state_dir.to_string_lossy(),
        &log_path.to_string_lossy(),
    );
    write_atomic(plist, text.as_bytes(), MODE_PUBLIC)
}

/// What a `service start|restart` changed before launchd was poked.
#[derive(Debug, Default)]
pub struct Synced {
    pub changes: Vec<String>,
    pub plist_rewritten: bool,
}

/// Make the deployment current *before* launchd runs it again.
///
/// `service restart` used to kickstart whatever the plist pointed at, which is
/// precisely how a stale `~/bin` copy survives a rebuild. Now: refresh the
/// installed binary from this one, repair a moved/missing target, and rewrite
/// the plist if its arguments drifted. Returns what changed so `ctl` can print
/// it and re-bootstrap when the plist itself changed.
pub fn sync(plist: &Path, state_dir: &Path) -> Synced {
    let mut out = Synced::default();
    let Ok(text) = fs::read_to_string(plist) else {
        return out;
    };
    let facts = parse(&text);
    let Ok(exe) = std::env::current_exe() else {
        return out;
    };
    let me = fs::canonicalize(&exe).unwrap_or(exe);
    let mut rewrite = false;

    if let Some(p) = facts.program.clone() {
        let target = PathBuf::from(&p);
        let foreign_name = target.file_name().and_then(|s| s.to_str()) != Some("surgechain");
        let repoint = !target.exists()
            || (is_symlink(&target) && !same_path(&target, &me))
            || (!same_path(&target, &me) && foreign_name);
        if repoint {
            rewrite = true;
            out.changes.push(format!(
                "the plist ran {p}, which cannot be refreshed; repointing it at {}",
                me.display()
            ));
        } else if !same_path(&target, &me)
            && !is_symlink(&target)
            && digest(&target) != digest(&me)
            && !newer_than(&target, &me)
        {
            match install_binary(&me, &target) {
                Ok(()) => out.changes.push(format!(
                    "replaced {} with this build ({VERSION})",
                    target.display()
                )),
                Err(e) => {
                    rewrite = true;
                    out.changes.push(format!(
                        "could not refresh {} ({e}); repointing the plist at {}",
                        target.display(),
                        me.display()
                    ));
                }
            }
        }
    } else {
        rewrite = true;
        out.changes
            .push("the plist had no ProgramArguments; rewriting it".to_string());
    }

    match resolve_state_dir(facts.state_dir.as_deref()) {
        Some(p) if same_path(&p, state_dir) => {}
        _ => {
            rewrite = true;
            out.changes.push(format!(
                "the plist's --state-dir was not {}; rewriting it",
                state_dir.display()
            ));
        }
    }
    if !facts.keep_alive {
        rewrite = true;
        out.changes
            .push("the plist had no KeepAlive; rewriting it".to_string());
    }

    if rewrite {
        match write_plist(&me, state_dir, plist) {
            Ok(()) => out.plist_rewritten = true,
            Err(e) => out
                .changes
                .push(format!("could not rewrite {}: {e}", plist.display())),
        }
    }
    out
}

/// One line in `verify` when the agent clearly runs another build. Silent
/// when there is no plist (fresh checkout) or the builds match.
pub fn stale_warning() {
    let Ok(plist) = service::plist_path() else {
        return;
    };
    let Ok(text) = fs::read_to_string(&plist) else {
        return;
    };
    let Some(p) = parse(&text).program else {
        return;
    };
    let target = PathBuf::from(&p);
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let me = fs::canonicalize(&exe).unwrap_or(exe);
    if same_path(&target, &me) {
        return;
    }
    if target.exists() && digest(&target) == digest(&me) {
        return;
    }
    log::warn(format!("the LaunchAgent runs a different build: {p}"));
    // PATH shadowing: the copy the shell runs may be neither this one nor the
    // agent's (field report 2026-12-28 — an old ~/bin copy ran every command
    // while the agent had the fresh ~/.local/bin build).
    if let Some(first) = crate::install::first_on_path() {
        if !same_path(&first, &me) {
            log::warn(format!(
                "  plain `surgechain` resolves to {} (first on PATH), not this binary ({})",
                first.display(),
                me.display()
            ));
        }
    }
    if target.exists() && newer_than(&target, &me) {
        // doctor --fix from here would DOWNGRADE the agent. Say so instead.
        log::info("  the agent's copy is NEWER than the one you ran — you are running an older");
        log::info(format!(
            "  copy (PATH shadowing?). Update every copy from the newest build:  {} install",
            target.display()
        ));
    } else {
        log::info("  this is the shim that `verify` is about to talk to; replace it with");
        log::info("  `surgechain doctor --fix` (or `--from target/release/surgechain`)");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plist_text(program: &str, state_dir: &str) -> String {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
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
  <key>ThrottleInterval</key><integer>10</integer>
</dict></plist>"#
        )
    }

    #[test]
    fn parses_program_arguments_and_flags() {
        let f = parse(&plist_text(
            "/Users/u/bin/surgechain",
            "/Users/u/.surgechain",
        ));
        assert_eq!(f.program.as_deref(), Some("/Users/u/bin/surgechain"));
        assert_eq!(f.args.len(), 4);
        assert_eq!(f.state_dir.as_deref(), Some("/Users/u/.surgechain"));
        assert!(f.keep_alive);
        assert_eq!(f.throttle, Some(10));
    }

    #[test]
    fn unescapes_xml_and_accepts_equals_form() {
        let f = parse(
            r#"<key>ProgramArguments</key><array><string>/tmp/a&amp;b/surgechain</string>
               <string>--state-dir=/tmp/x</string></array>
               <key>KeepAlive</key><false/>"#,
        );
        assert_eq!(f.program.as_deref(), Some("/tmp/a&b/surgechain"));
        assert_eq!(f.state_dir.as_deref(), Some("/tmp/x"));
        assert!(!f.keep_alive);
        assert_eq!(f.throttle, None);
    }

    #[test]
    fn python_plist_is_repointed() {
        let tmp = tempfile::tempdir().unwrap();
        let plist = tmp.path().join("a.plist");
        fs::write(
            &plist,
            plist_text("/Users/u/Downloads/SurgeChain/surgechain.py", "/tmp/s"),
        )
        .unwrap();
        let src = tmp.path().join("surgechain");
        fs::write(&src, b"binary").unwrap();
        let r = inspect(&Ctx {
            plist: Some(&plist),
            state_dir: Path::new("/tmp/s"),
            source: &src,
            macos: false,
        });
        assert_eq!(r.problems.len(), 1);
        assert_eq!(r.problems[0].kind, Kind::RewritePlist);
        assert!(r.problems[0].what.contains("Python"));
    }

    #[test]
    fn missing_target_is_repointed_not_copied() {
        let tmp = tempfile::tempdir().unwrap();
        let plist = tmp.path().join("a.plist");
        fs::write(&plist, plist_text("/nope/surgechain", "/tmp/s")).unwrap();
        let src = tmp.path().join("surgechain");
        fs::write(&src, b"binary").unwrap();
        let r = inspect(&Ctx {
            plist: Some(&plist),
            state_dir: Path::new("/tmp/s"),
            source: &src,
            macos: false,
        });
        assert!(matches!(r.problems[0].kind, Kind::RewritePlist));
        assert!(r.problems[0].what.contains("does not exist"));
    }

    #[test]
    fn different_bytes_are_a_stale_deployment() {
        let tmp = tempfile::tempdir().unwrap();
        let installed = tmp.path().join("configured/surgechain");
        fs::create_dir_all(installed.parent().unwrap()).unwrap();
        fs::write(&installed, b"old build").unwrap();
        let src = tmp.path().join("surgechain");
        fs::write(&src, b"new build").unwrap();
        let plist = tmp.path().join("a.plist");
        fs::write(&plist, plist_text(installed.to_str().unwrap(), "/tmp/s")).unwrap();

        let r = inspect(&Ctx {
            plist: Some(&plist),
            state_dir: Path::new("/tmp/s"),
            source: &src,
            macos: false,
        });
        assert_eq!(r.problems.len(), 1);
        assert_eq!(
            r.problems[0].kind,
            Kind::Replace {
                target: installed.clone()
            }
        );
        assert!(r.problems[0].detail.contains("rebuilt but never copied"));

        // The repair really replaces the bytes.
        let ctx = Ctx {
            plist: Some(&plist),
            state_dir: Path::new("/tmp/s"),
            source: &src,
            macos: false,
        };
        apply(&r.problems[0], &ctx).unwrap();
        assert_eq!(fs::read(&installed).unwrap(), b"new build");
        let after = inspect(&ctx);
        assert!(after.problems.is_empty(), "{:?}", after.problems);
        assert!(after.ok.iter().any(|o| o.contains("byte-identical")));
    }

    #[test]
    fn a_newer_installed_copy_is_never_downgraded() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("old/surgechain");
        fs::create_dir_all(src.parent().unwrap()).unwrap();
        fs::write(&src, b"build from yesterday").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        let installed = tmp.path().join("bin/surgechain");
        fs::create_dir_all(installed.parent().unwrap()).unwrap();
        fs::write(&installed, b"build from today").unwrap();
        let plist = tmp.path().join("a.plist");
        fs::write(&plist, plist_text(installed.to_str().unwrap(), "/tmp/s")).unwrap();

        let ctx = Ctx {
            plist: Some(&plist),
            state_dir: Path::new("/tmp/s"),
            source: &src,
            macos: false,
        };
        let r = inspect(&ctx);
        assert_eq!(r.problems.len(), 1);
        assert_eq!(r.problems[0].kind, Kind::Advice);
        assert!(r.problems[0].what.contains("newer build"));

        // --fix must leave the newer copy alone.
        apply(&r.problems[0], &ctx).unwrap();
        assert_eq!(fs::read(&installed).unwrap(), b"build from today");
    }

    #[test]
    fn identical_builds_are_quiet() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("surgechain");
        fs::write(&src, b"same").unwrap();
        let plist = tmp.path().join("a.plist");
        fs::write(&plist, plist_text(src.to_str().unwrap(), "/tmp/s")).unwrap();
        let r = inspect(&Ctx {
            plist: Some(&plist),
            state_dir: Path::new("/tmp/s"),
            source: &src,
            macos: false,
        });
        assert!(r.problems.is_empty(), "{:?}", r.problems);
        assert!(r.ok.iter().any(|o| o.contains("exact binary")));
    }

    #[test]
    fn state_dir_drift_is_a_rewrite() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("surgechain");
        fs::write(&src, b"x").unwrap();
        let plist = tmp.path().join("a.plist");
        fs::write(&plist, plist_text(src.to_str().unwrap(), "/tmp/other")).unwrap();
        let r = inspect(&Ctx {
            plist: Some(&plist),
            state_dir: Path::new("/tmp/s"),
            source: &src,
            macos: false,
        });
        assert_eq!(r.problems.len(), 1);
        assert!(r.problems[0].what.contains("--state-dir"));
    }

    #[test]
    fn write_plist_round_trips_through_parse() {
        let tmp = tempfile::tempdir().unwrap();
        let plist = tmp.path().join("a.plist");
        let src = tmp.path().join("surgechain");
        fs::write(&src, b"x").unwrap();
        write_plist(&src, tmp.path(), &plist).unwrap();
        let f = parse(&fs::read_to_string(&plist).unwrap());
        assert_eq!(f.program.unwrap(), src.to_string_lossy());
        assert_eq!(f.state_dir.unwrap(), tmp.path().to_string_lossy());
        assert!(f.keep_alive);
        assert_eq!(f.throttle, Some(10));
    }

    const PROFILE: &str = r#"
[General]
dns-server = 10.64.0.1

[Proxy]
Mullvad = wireguard, section-name=mullvad
NodeMaven-GB = socks5, gate.nodemaven.com, 1080, user, pass, udp-relay=true, underlying-proxy=Mullvad

[WireGuard mullvad]
private-key = KEY1
self-ip     = 10.150.46.3
dns-server  = 10.64.0.1
mtu         = 1280
peer = (public-key = PEER1, allowed-ips = "0.0.0.0/0, ::/0", endpoint = 127.0.0.1:51820, keepalive = 25)

[Rule]
FINAL,Mullvad
"#;

    fn want() -> Expected<'static> {
        Expected {
            private_key: "KEY1",
            self_ip: "10.150.46.3",
            peer_key: "PEER1",
            shim_port: 51820,
        }
    }

    #[test]
    fn a_profile_from_the_current_state_has_no_drift() {
        assert!(profile_drift(PROFILE, &want()).is_empty());
    }

    #[test]
    fn a_profile_from_another_device_or_relay_is_named() {
        let stale = PROFILE
            .replace("self-ip     = 10.150.46.3", "self-ip     = 10.69.122.190")
            .replace("PEER1", "PEER0")
            .replace("private-key = KEY1", "private-key = OLDKEY")
            .replace("127.0.0.1:51820", "127.0.0.1:51821");
        let drift = profile_drift(&stale, &want());
        assert_eq!(drift.len(), 4, "{drift:?}");
        assert!(drift.iter().any(|d| d.contains("self-ip 10.69.122.190")));
        assert!(drift.iter().any(|d| d.contains("relay public key")));
        assert!(drift.iter().any(|d| d.contains("private key")));
        assert!(drift.iter().any(|d| d.contains("endpoint 127.0.0.1:51821")));
        // The private key itself must never be echoed.
        assert!(!drift.join(" ").contains("OLDKEY"));
    }

    #[test]
    fn a_profile_without_the_managed_section_is_drift() {
        let drift = profile_drift("[General]\nskip-proxy = 127.0.0.1\n", &want());
        assert_eq!(drift.len(), 1);
        assert!(drift[0].contains("no [WireGuard mullvad] section"));
    }

    #[test]
    fn install_binary_refuses_a_foreign_name() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("surgechain");
        fs::write(&src, b"x").unwrap();
        let e = install_binary(&src, &tmp.path().join("sudo")).unwrap_err();
        assert!(e.is_user_error());
        assert!(e.to_string().contains("not named 'surgechain'"));
    }
}
