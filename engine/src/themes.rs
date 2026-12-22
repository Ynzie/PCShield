//! Themes, and the no-prompt shortcuts that carry the theme's icon.
use crate::util::*;
use crate::{install, paths, settings, win};
use anyhow::{bail, Result};
use serde_json::{json, Value};
use std::path::PathBuf;

pub struct Theme {
    pub id: &'static str,
    pub label: &'static str,
    /// Title bar: same solid color as the app's header (web/app.css --caption), so the top reads as one bar.
    pub caption: u32,
    pub caption_text: u32,
    pub ico: &'static [u8],
    pub png: &'static [u8],
}

macro_rules! theme {
    ($id:literal, $label:literal, $caption:literal, $text:literal) => {
        Theme { id: $id, label: $label, caption: $caption, caption_text: $text,
            ico: include_bytes!(concat!("../../icons/", $id, ".ico")),
            png: include_bytes!(concat!("../../web/icons/", $id, ".png")) }
    };
}

pub static THEMES: [Theme; 5] = [
    theme!("kara", "Kara - Purple", 0x0d0816, 0x9a8fb0),
    theme!("kaleb", "Kaleb - Red", 0x120707, 0xa68e8e),
    theme!("anthony", "Anthony - Cotton Candy", 0x0d0b14, 0x9d95ae),
    theme!("james", "James - Green", 0x06100b, 0x8a9b91),
    theme!("dnarte", "Dnarte - Dark Blue", 0x070b17, 0x8c93a8),
];

pub fn find(id: &str) -> Option<&'static Theme> {
    THEMES.iter().find(|t| t.id == id)
}

/// The saved choice, if one was made.
pub fn chosen() -> Option<&'static Theme> {
    settings::get_str("theme").and_then(|t| find(&t))
}

pub fn current() -> &'static Theme {
    chosen().unwrap_or(&THEMES[0])
}

pub fn info() -> Value {
    let all: Obj = THEMES.iter().map(|t| (t.id.to_string(), json!(t.label))).collect();
    json!({"theme": chosen().map(|t| t.id), "themes": all})
}

/// The theme's .ico in the data folder: a fixed place shortcuts can point at.
pub fn icon_file(t: &Theme) -> std::io::Result<PathBuf> {
    let dir = paths::get().icons();
    std::fs::create_dir_all(&dir)?;
    let file = dir.join(format!("{}.ico", t.id));
    if std::fs::read(&file).ok().as_deref() != Some(t.ico) {
        std::fs::write(&file, t.ico)?;
    }
    Ok(file)
}

const LAUNCHER: &str = "PC Shield Launcher";

/// Desktop, Start menu
fn shortcut_paths() -> [String; 2] {
    let p = paths::get();
    [p.desktop, p.start_menu].map(|d| format!("{d}\\PC Shield.lnk"))
}

pub fn shortcuts() -> Value {
    let [desktop, start] = shortcut_paths().map(|p| win::is_file(&p));
    json!({"desktop": desktop, "start": start, "moved": install::task_moved(LAUNCHER)})
}

fn write_shortcut(lnk: &str, t: &Theme) -> Result<()> {
    win::write_shortcut(lnk, &sys_exe("schtasks"), &format!("/run /tn \"{LAUNCHER}\""),
        &text(&paths::get().install_dir()), &text(&icon_file(t)?), "PC Shield")
}

/// Shortcuts that open PC Shield without the admin prompt: they start a task whose command is fixed, so nothing can
/// be passed in.
pub fn create_shortcuts() -> Result<Value> {
    if let Err(e) = install::register_task(LAUNCHER, "", "", "-ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances Parallel -Priority 4") {
        bail!("{e}");
    }
    for lnk in shortcut_paths() {
        write_shortcut(&lnk, current())?;
    }
    let mut r = shortcuts();
    r["ok"] = json!(true);
    Ok(r)
}

pub fn set_theme(id: &str) -> Result<Value> {
    let Some(t) = find(id) else { return Ok(fail("Unknown theme")) };
    settings::save("theme", json!(id))?;
    let mut changed = false;
    for lnk in shortcut_paths().iter().filter(|l| win::is_file(l)) {
        write_shortcut(lnk, t)?;
        changed = true;
    }
    if changed {
        win::refresh_icons();
    }
    Ok(json!({"ok": true, "theme": id}))
}
