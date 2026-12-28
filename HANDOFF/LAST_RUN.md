the last time we were having trouble to reach api.mullvad.net, it might be related to DNS resolver on macos,
specifically [!   api.mullvad.net is unreachable directly: request to https://api.mullvad.net/app/v1/relays failed: error sending request for url (https://api.mullvad.net/app/v1/relays): client error (Connect): tcp connect error: Operation timed out (os error 60)
  retrying the API through NodeMaven (it sees the hostname,
  not the TLS contents)
], we have been stuck here for a couple of runs now and you were in the middle of fixing it

----------

session was cut off while you were saying and editing:

Now implementing the auto-evict logic in the Mullvad client.
Edited 3 files
Edited mod.rs+41 lines-12 lines
project/src/mullvad/mod.rs
/// Options for [`register_device`]. Defaults are the safe ones: no reuse, no
/// eviction, no confirmation — a full account then errors instead of deleting.
#[derive(Debug, Clone, Default)]
pub struct RegisterOptions {
    /// Rotate the key on an existing device with this exact name (Python
    /// `reuse_name`); no slot is consumed.
    pub reuse: Option<String>,
    /// Explicit device id (or name) to delete when all slots are used.
    pub evict: Option<String>,
    /// The user passed `--yes`. Required for any deletion.
    pub confirmed: bool,
}
/// Options for [`register_device`]. Defaults are the safe ones: no reuse, no
/// eviction, no confirmation — a full account then errors instead of deleting.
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
/// run (every `setup` registers a device, so they pile up). Ties and missing
/// `created` stamps cannot be ranked, so they sort after dated ones; the id
/// breaks the tie deterministically. Nothing is deleted here: this only
/// chooses, and the caller logs what it picked.
pub fn auto_evict_target<'a>(devices: &'a [Device], keep: Option<&str>) -> Option<&'a Device> {
    let mut cands: Vec<&Device> = devices
        .iter()
        .filter(|d| {
            !matches!(keep, Some(k) if k == d.id || Some(k) == d.name.as_deref())
        })
        .collect();
    cands.sort_by(|a, b| {
        let ka = a.created.as_deref().unwrap_or("");
        let kb = b.created.as_deref().unwrap_or("");
        kb.cmp(ka).then_with(|| a.id.cmp(&b.id))
    });
    cands.first().copied()
}


Edited mod.rs+35 lines-14 lines
project/src/mullvad/mod.rs
    if devices.len() as u32 >= limit {
        let Some(target) = &opts.evict else {
            let mut lines: Vec<String> = devices.iter().map(Device::display_line).collect();
            lines.sort();
            return Err(Error::user(format!(
                "all {limit} Mullvad device slots are used; nothing was deleted.\n{}\n\
                 Free a slot yourself, pass --evict <device-id> --yes to delete one \
                 explicitly, or --reuse-device <name> to rotate an existing device.",
                lines.join("\n")
            )));
        };
        evict(mv, &devices, target, opts.confirmed)?;
        devices.retain(|d| d.id != *target && d.name.as_deref() != Some(target.as_str()));
    }
    if devices.len() as u32 >= limit {
        // Explicit --evict wins; with --auto-evict (the default for `setup`)
        // the newest device this machine is not using is freed instead.
        let auto = opts.evict.is_none() && opts.auto_evict;
        let target: Option<String> = match &opts.evict {
            Some(t) => Some(t.clone()),
            None if auto => auto_evict_target(&devices, opts.keep.as_deref()).map(|d| d.id.clone()),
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
    
Edited mod.rs+6 lines-3 lines
/// * `me()` errors abort — no fallback-on-failure.
/// * Full slots without `evict` + `confirmed` -> actionable error, no deletion.
/// * Create 400/409/429 -> error with guidance, no second eviction round.
/// * `me()` errors abort — no fallback-on-failure.
/// * Full slots without `evict` + `confirmed` -> actionable error, no deletion.
///   Exception (LAST_RUN 2026-12-26): with `auto_evict` the newest device not
///   in `keep` is deleted, with a warning naming it; `--no-auto-evict` turns
///   that off and restores the error.
/// * Create 400/409/429 -> error with guidance, no second eviction round.