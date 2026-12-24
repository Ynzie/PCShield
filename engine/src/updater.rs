//! Updates from this repo's GitHub releases. Checks for the latest published one, downloads PCShield.exe, compares its
//! SHA-256 with the one GitHub lists, swaps it in and restarts. Nothing is downloaded until the user clicks Update.
use crate::install::{self, newer};
use crate::util::*;
use crate::{net, paths, settings, REPO, VERSION};
use anyhow::{bail, Context, Result};
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

const ASSET: &str = "PCShield.exe";
const MAX_BYTES: u64 = 300 << 20;
const CHECK_EVERY: i64 = 24 * 3600;

fn releases() -> String {
    format!("https://github.com/{REPO}/releases")
}

/// Only this repo's release downloads.
pub fn asset_ok(link: &str) -> bool {
    url::Url::parse(link).is_ok_and(|u| {
        u.scheme() == "https"
            && u.host_str() == Some("github.com")
            && u.port().is_none()
            && u.path().starts_with(&format!("/{REPO}/releases/download/"))
            && u.path().ends_with(&format!("/{ASSET}"))
    })
}

pub fn parse_release(r: &Value) -> Value {
    let tag = s(r, "tag_name");
    let asset = r["assets"].as_array().into_iter().flatten().find(|a| s(a, "name") == ASSET).cloned().unwrap_or_default();
    let sha = s(&asset, "digest").strip_prefix("sha256:").unwrap_or("").to_lowercase();
    let sha = if sha.len() == 64 && sha.bytes().all(|b| b.is_ascii_hexdigit()) { sha } else { String::new() };
    let latest = tag.trim_start_matches(['v', 'V']);
    json!({
        "latest": (!latest.is_empty()).then_some(latest), "tag": tag,
        "name": if s(r, "name").is_empty() { tag } else { s(r, "name") },
        "notes": s(r, "body").chars().take(4000).collect::<String>(),
        "published": s(r, "published_at"),
        "page": if s(r, "html_url").is_empty() { releases() } else { s(r, "html_url").into() },
        "download": s(&asset, "browser_download_url"), "size": num(&asset["size"]).max(0), "sha256": sha,
    })
}

pub fn auto_enabled() -> bool {
    settings::get_bool("update_auto", true)
}

pub fn set_auto(on: bool) -> Result<Value> {
    settings::save("update_auto", json!(on))?;
    Ok(json!({"ok": true, "auto": on}))
}

/// Seconds since the last check. A clock that was set back counts as "long ago".
fn checked_ago() -> Option<i64> {
    let t = chrono::DateTime::parse_from_rfc3339(&settings::get_str("update_checked")?).ok()?;
    Some((chrono::Local::now() - t.with_timezone(&chrono::Local)).num_seconds()).filter(|n| *n >= 0)
}

/// Is the last answer still good? One about a release that wasn't ready is only good for a few minutes.
fn fresh() -> bool {
    let keep = if being_built(&settings::get("update_info")) { 600 } else { CHECK_EVERY };
    checked_ago().is_some_and(|n| n < keep)
}

pub fn due() -> bool {
    auto_enabled() && !fresh()
}

/// A release is public before GitHub has built its exe, which takes about 20 minutes.
fn being_built(info: &Value) -> bool {
    let age = chrono::DateTime::parse_from_rfc3339(s(info, "published")).map(|t| (chrono::Utc::now() - t.with_timezone(&chrono::Utc)).num_minutes());
    s(info, "download").is_empty() && newer(s(info, "latest"), VERSION) && age.is_ok_and(|m| m < 120)
}

fn describe(info: &Value, checked: Value) -> Value {
    let latest = s(info, "latest");
    let building = being_built(info);
    let available = newer(latest, VERSION) && !building;
    let can = available && asset_ok(s(info, "download")) && !s(info, "sha256").is_empty();
    let msg = match (info["none"] == json!(true), available, can) {
        (true, ..) => "No releases published yet.".to_string(),
        _ if building => format!("Version {latest} is on its way: GitHub is still building it. Check again in about 20 minutes."),
        (_, true, true) => format!("Version {latest} is available."),
        (_, true, false) => format!("Version {latest} is available. Download it from the releases page."),
        _ => "You're on the latest version.".into(),
    };
    let mut r = json!({"ok": true, "current": VERSION, "checked": checked, "available": available, "can_install": can,
        "message": msg, "auto": auto_enabled()});
    for k in ["latest", "name", "notes", "published", "page", "size"] {
        r[k] = info[k].clone();
    }
    r
}

/// Without `force`, a result less than a day old is reused.
pub fn check(force: bool) -> Result<Value> {
    if !force && fresh() {
        return Ok(cached());
    }
    let api = format!("https://api.github.com/repos/{REPO}/releases/latest");
    let reply = net::get(&api, "application/vnd.github+json", Duration::from_secs(15)).and_then(|r| Ok((r.status, r.text()?)));
    let oops = |m: String| Ok(json!({"ok": false, "current": VERSION, "auto": auto_enabled(), "message": m}));
    let info = match reply {
        Err(e) => return oops(format!("Couldn't reach GitHub ({e}).")),
        Ok((404, _)) => json!({"latest": null, "page": releases(), "none": true}),
        Ok((200, body)) => match serde_json::from_str(&body) {
            Ok(r) => parse_release(&r),
            Err(_) => return oops("GitHub's answer couldn't be read - try again later.".into()),
        },
        Ok((code, _)) => return oops(format!("GitHub answered {code} - try again later.")),
    };
    let checked = json!(now_iso());
    settings::save_many([("update_info".to_string(), info.clone()), ("update_checked".to_string(), checked.clone())]
        .into_iter().collect())?;
    Ok(describe(&info, checked))
}

pub fn cached() -> Value {
    let info = settings::get("update_info");
    if info.is_null() {
        return json!({"ok": true, "current": VERSION, "available": false, "checked": null, "auto": auto_enabled()});
    }
    describe(&info, settings::get("update_checked"))
}

// ---------------------------------------------------------------- install
#[derive(Clone, Default, Serialize)]
pub struct Progress {
    pub running: bool,
    pub done: u64,
    pub total: u64,
    pub stage: String,
    pub error: String,
    pub finished: bool,
}

static STATE: Mutex<Option<Progress>> = Mutex::new(None);

fn with<R>(f: impl FnOnce(&mut Progress) -> R) -> R {
    f(lock(&STATE).get_or_insert_with(Progress::default))
}

pub fn state() -> Progress {
    with(|p| p.clone())
}

/// `restart` gets the exe to start next.
pub fn start_install(restart: impl FnOnce(PathBuf) + Send + 'static) -> Value {
    let busy = with(|p| {
        if p.running {
            return true;
        }
        *p = Progress { running: true, stage: "Checking GitHub".into(), ..Default::default() };
        false
    });
    if busy {
        return fail("Already updating.");
    }
    std::thread::spawn(move || {
        let r = std::panic::catch_unwind(install_latest).unwrap_or_else(|_| Err(anyhow::anyhow!("something unexpected went wrong")));
        match r {
            Ok(exe) => {
                with(|p| (p.running, p.finished) = (false, true));
                restart(exe);
            }
            Err(e) => {
                log(format!("update failed: {e:#}"));
                with(|p| *p = Progress { error: format!("{e:#}"), ..Default::default() });
            }
        }
    });
    ok()
}

fn install_latest() -> Result<PathBuf> {
    let r = check(true)?;
    if r["ok"] != json!(true) {
        bail!("{}", s(&r, "message"));
    }
    if r["available"] != json!(true) {
        bail!("{}", s(&r, "message"));
    }
    let rel = settings::get("update_info");
    if !asset_ok(s(&rel, "download")) {
        bail!("That release has no {ASSET} - download it from the releases page.");
    }
    if s(&rel, "sha256").is_empty() {
        bail!("GitHub didn't list a checksum for the download, so it can't be verified. Download it from the releases page instead.");
    }
    let latest = s(&rel, "latest").to_string();
    let size = num(&rel["size"]) as u64;
    with(|p| (p.stage, p.total) = (format!("Downloading {latest}"), size));
    let tmp = Temp(paths::get().data.join("update-PCShield.exe")); // admin-only folder: nothing can swap it after the check
    if download(s(&rel, "download"), &tmp.0, size)? != s(&rel, "sha256") {
        bail!("The download didn't match GitHub's checksum - not installing it.");
    }
    with(|p| p.stage = "Installing".into());
    let exe = install::install_update(&tmp.0, &latest)?;
    log(format!("updated {VERSION} -> {latest}"));
    with(|p| p.stage = format!("Updated to {latest} - restarting"));
    Ok(exe)
}

struct Temp(PathBuf);
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Returns the file's SHA-256.
fn download(url: &str, dest: &Path, size: u64) -> Result<String> {
    let mut r = net::get(url, "application/octet-stream", Duration::from_secs(60)).map_err(anyhow::Error::msg)?;
    if r.status != 200 {
        bail!("GitHub answered {} for the download.", r.status);
    }
    let mut f = std::fs::File::create(dest).context("Couldn't save the download")?;
    let (mut hash, mut got, mut buf) = (Sha256::new(), 0u64, vec![0; 1 << 16]);
    loop {
        let n = r.body.read(&mut buf).context("The download was interrupted")?;
        if n == 0 {
            break;
        }
        got += n as u64;
        if got > MAX_BYTES || (size > 0 && got > size) {
            bail!("The download is bigger than the release says.");
        }
        hash.update(&buf[..n]);
        f.write_all(&buf[..n]).context("Couldn't save the download")?;
        with(|p| p.done = got);
    }
    if size > 0 && got != size {
        bail!("The download was cut short.");
    }
    Ok(base16ct::lower::encode_string(&hash.finalize()))
}
