//! The one door between the UI and everything else. web/app.js calls `api.<name>(...)`; each name is a line below.
use crate::util::*;
use crate::*;
use anyhow::{bail, Result};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Pick {
    Files,
    Folder,
    VpnConfig,
}

/// What only the window can do.
pub trait Host: Send + Sync {
    fn pick(&self, what: Pick) -> Vec<String>;
    /// Open a link in the user's normal (non-admin) browser.
    fn open_url(&self, url: &str);
    /// Show a file or folder in Explorer.
    fn show_in_folder(&self, path: &str);
    fn theme_changed(&self);
    /// Start the updated exe, then quit.
    fn restart(&self, exe: PathBuf);
}

struct Args<'a>(&'a [Value]);

impl Args<'_> {
    fn text(&self, i: usize) -> &str {
        self.0.get(i).and_then(Value::as_str).unwrap_or("")
    }
    fn opt(&self, i: usize) -> Option<&str> {
        self.0.get(i).and_then(Value::as_str).filter(|s| !s.is_empty())
    }
    fn flag(&self, i: usize, default: bool) -> bool {
        self.0.get(i).and_then(Value::as_bool).unwrap_or(default)
    }
    fn list(&self, i: usize) -> Vec<String> {
        self.0.get(i).map(strings).unwrap_or_default()
    }
}

/// Never fails: problems come back as {"error": "..."}, which the UI shows.
pub fn call(method: &str, args: &[Value], host: &Arc<dyn Host>) -> Value {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| dispatch(method, &Args(args), host))) {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => {
            log(format!("{method}: {e:#}"));
            json!({"error": explain(&e)})
        }
        Err(_) => json!({"error": "Something unexpected went wrong (details in pcshield.log)."}),
    }
}

fn dispatch(method: &str, a: &Args, host: &Arc<dyn Host>) -> Result<Value> {
    Ok(match method {
        // general
        "info" => json!({"admin": win::is_admin(), "version": VERSION, "log": text(&paths::get().log())}),
        "open_url" => open_url(a.text(0), host),
        "pick_files" => json!(host.pick(Pick::Files)),
        "pick_folder" => json!(host.pick(Pick::Folder).first()),
        "get_theme" => themes::info(),
        "set_theme" => {
            let r = themes::set_theme(a.text(0));
            host.theme_changed();
            r?
        }
        "shortcuts" => themes::shortcuts(),
        "create_shortcuts" => themes::create_shortcuts()?,
        "trusted" => json!(trust::trusted_list()),
        "trust_add" => trust::add(a.text(0))?,
        "trust_remove" => trust::remove(a.text(0))?,
        "trust_reset" => trust::reset()?,
        "close_mode" => json!({"tray": settings::get_bool("close_to_tray", true)}),
        "set_close_mode" => save("close_to_tray", json!(a.flag(0, true)))?,
        "autostart_status" => autostart::status(),
        "set_autostart" => autostart::set_enabled(a.flag(0, false))?,

        // updates
        "update_status" => with_install(updater::cached()),
        "check_updates" => with_install(updater::check(true)?),
        "set_update_auto" => updater::set_auto(a.flag(0, true))?,
        "install_update" => {
            let host = host.clone();
            updater::start_install(move |exe| host.restart(exe))
        }
        "update_state" => json!(updater::state()),

        // dashboard
        "dashboard" => dashboard(),
        "update_definitions" => {
            let r = ps("Update-MpSignature -ErrorAction Stop");
            match (r.code, r.err.trim()) {
                (0, _) => done("Definitions updated."),
                (_, "") => bail!("Defender couldn't update its definitions."),
                (_, e) => bail!("{e}"),
            }
        }

        // scanner
        "start_scan" => scanner::start_scan(a.opt(0).unwrap_or("quick"), a.opt(1)),
        "scan_state" => json!(scanner::state()),
        "cancel_scan" => scanner::cancel_scan(),
        "reports" => json!(scanner::list_reports()),
        "report" => scanner::current_report(a.text(0))?,
        "delete_report" => scanner::delete_report(a.text(0))?,
        "apply_actions" => {
            scanner::apply_actions(a.text(0), a.0.get(1).and_then(Value::as_array).map_or(&[][..], Vec::as_slice))?
        }
        "exclusions" => json!(scanner::exclusions()),
        "remove_exclusion" => scanner::remove_exclusion(a.text(0))?,
        "schedules" => scanner::get_schedules(),
        "set_schedule" => scanner::set_schedule(a.text(0), a.flag(1, false), a.text(2), a.text(3), a.text(4))?,

        // startup, bloatware, performance
        "startup" => json!(system::startup_entries()),
        "set_startup" => system::set_startup(a.text(0), a.flag(1, true))?,
        "bloat" => system::bloat_scan(a.flag(0, false)),
        "uninstall" => system::uninstall(a.text(0), a.text(1)),
        "diagnostics" => {
            let d = system::diagnostics();
            settings::save("health_flags", json!(d["flags"].as_array().map_or(0, Vec::len)))?;
            d
        }
        "processes" => system::top_processes(),

        // privacy
        "privacy_toggles" => privacy::toggles(),
        "set_privacy" => privacy::set_toggle(a.text(0), a.flag(1, true))?,
        "privacy_all" => privacy::set_all(a.flag(0, false)),
        "remote_access" => privacy::remote_access(),
        "set_windows_remote" => privacy::set_windows_remote(a.text(0), a.flag(1, false))?,
        "kill_tool" => privacy::kill_tool(&a.list(0)),
        "device_usage" => privacy::device_usage(a.text(0))?,
        "set_device_access" => privacy::set_device_access(a.text(0), a.flag(1, true))?,

        // identity
        "check_email" => identity::check_email(a.text(0))?,
        "last_footprint" => settings::get("footprint"),
        "check_password" => identity::check_password(a.text(0)),

        // cleaner
        "clean_drives" => cleaner::drives(),
        "clean_check" => cleaner::check(a.text(0)),
        "clean_state" => json!(cleaner::state()),
        "clean_cancel" => cleaner::cancel(),
        "clean_junk" => cleaner::clean_junk(a.list(0)),
        "clean_recycle" => cleaner::recycle(a.list(0)),
        "clean_move" => cleaner::move_items(a.list(0), a.text(1)),
        "clean_moved" => cleaner::moved()?,
        "clean_undo" => cleaner::undo(a.text(0)),
        "clean_show" => {
            let p = a.text(0);
            if !is_abs(p) || p.contains('"') || !win::exists(p) {
                return Ok(fail("That isn't there any more."));
            }
            host.show_in_folder(p);
            ok()
        }

        // shredder
        "shred_inspect" => shredder::inspect(&a.list(0)),
        "shred_start" => {
            let passes = a.0.get(1).map_or(1, num).clamp(1, 7) as u32;
            shredder::start(a.list(0), passes, a.flag(2, true))
        }
        "shred_state" => json!(shredder::state()),
        "drives" => shredder::drives(),
        "wipe_free" => shredder::wipe_free_space(a.text(0)),
        "wipe_state" => json!(shredder::wipe_state()),

        // vpn
        "vpn_status" => vpn::status(),
        "vpn_toggle" => vpn::toggle(),
        "vpn_connect" => vpn::connect(a.opt(0)),
        "vpn_disconnect" => vpn::disconnect(a.opt(0)),
        "vpn_import" => match host.pick(Pick::VpnConfig).first() {
            Some(f) => vpn::import_config(Path::new(f))?,
            None => json!({"ok": false, "cancelled": true}),
        },
        "vpn_remove" => vpn::remove_config(a.text(0))?,
        "vpn_set_default" => vpn::set_default(a.text(0))?,
        "public_ip" => vpn::public_ip(),
        _ => bail!("PC Shield has no \"{method}\"."),
    })
}

fn save(key: &str, v: Value) -> Result<Value> {
    settings::save(key, v)?;
    Ok(ok())
}

fn with_install(mut r: Value) -> Value {
    r["install"] = install::installed_info();
    r
}

fn open_url(url: &str, host: &Arc<dyn Host>) -> Value {
    let known = ["https://", "ms-settings:", "windowsdefender:"].iter().any(|p| url.starts_with(p));
    if !known || url.contains(['"', '\r', '\n', ' ']) {
        return fail("Blocked an unexpected link.");
    }
    host.open_url(url);
    ok()
}

fn dashboard() -> Value {
    let (private, total) = privacy::score();
    json!({"protection": system::protection_status(), "last_scan": scanner::last_report(), "scan": scanner::state(),
        "vpn": vpn::status(), "privacy": {"private": private, "total": total}, "footprint": settings::get("footprint"),
        "health_flags": settings::get("health_flags"), "admin": win::is_admin()})
}
