//! Keeping the admin side of PC Shield out of reach of normal programs.
//!
//! 1. The no-prompt shortcut, start-with-Windows and scheduled scans are tasks that run an exe with admin rights. If
//!    that exe sat in Downloads, anything could replace it and start the task. So the tasks always run a copy in
//!    Program Files, which only admins can change.
//! 2. Reports, settings and VPN configs are acted on with admin rights. They live in ProgramData\PCShield, locked so
//!    only admins and SYSTEM can write there.
use crate::util::*;
use crate::{paths, settings, win, VERSION};
use anyhow::{Context, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Read, Seek};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::Mutex;
use std::time::Duration;

/// SIDs, so they work on a Windows in any language.
const ADMINS: &str = "*S-1-5-32-544";
const SYSTEM: &str = "*S-1-5-18";
const USERS: &str = "*S-1-5-32-545";
const SIGNED_IN: &str = "*S-1-5-4";

pub const TASKS: [&str; 4] = ["PC Shield", "PC Shield Launcher", "PC Shield Quick Scan", "PC Shield Deep Scan"];

/// "v1.10.2" -> [1, 10, 2]
pub fn version_parts(v: &str) -> Option<Vec<u32>> {
    v.trim().trim_start_matches(['v', 'V']).split('-').next()?.split('.').map(|n| n.parse().ok()).collect()
}

/// Is `a` a later version than `b`? ("2.0" = "2.0.0")
pub fn newer(a: &str, b: &str) -> bool {
    let trim = |v: &str| {
        version_parts(v).map(|mut p| {
            while p.last() == Some(&0) {
                p.pop();
            }
            p
        })
    };
    matches!((trim(a), trim(b)), (Some(a), Some(b)) if a > b)
}

// ---------------------------------------------------------------- the running exe
static SELF: Mutex<Option<File>> = Mutex::new(None);
static PIN_FAILED: AtomicBool = AtomicBool::new(false);

/// Hold our own exe open from the start so nothing can swap the file while we run. Otherwise a program could
/// replace the exe in Downloads and PC Shield would copy the replacement into Program Files. The Program Files copy
/// needs no pin (only admins can change it), and an update has to be able to rename it.
pub fn pin_exe() {
    if !running_installed() {
        let exe = paths::get().exe;
        for _ in 0..10 {
            match win::open_locked(&exe) {
                Ok(f) => return *lock(&SELF) = Some(f),
                Err(_) => std::thread::sleep(Duration::from_millis(200)),
            }
        }
        // Some program has it open for changing. The app still works, but nothing gets copied into Program Files.
        PIN_FAILED.store(true, SeqCst);
        log(format!("another program has {} open for changing", exe.display()));
    }
}

fn unpin_exe() {
    *lock(&SELF) = None;
}

fn sha256(mut f: impl Read) -> io::Result<[u8; 32]> {
    let mut h = Sha256::new();
    let mut buf = vec![0; 1 << 20];
    loop {
        match f.read(&mut buf)? {
            0 => return Ok(h.finalize().into()),
            n => h.update(&buf[..n]),
        }
    }
}

/// Put `src` at `dst`, even while `dst` is running (a running exe can be renamed, not overwritten).
pub fn replace_file(src: &mut dyn Read, dst: &Path) -> io::Result<()> {
    let with = |ext: String| PathBuf::from(format!("{}.{ext}", dst.display()));
    let new = with("new".into());
    let r = (|| {
        let mut f = File::create(&new)?;
        io::copy(src, &mut f)?;
        f.sync_all()?;
        drop(f);
        if win::rename(&new, dst).is_ok() {
            return Ok(());
        }
        let old = with(format!("{}.old", random_hex(4)));
        win::rename(dst, &old)?;
        win::rename(&new, dst).inspect_err(|_| {
            let _ = win::rename(&old, dst);
        })
    })();
    if r.is_err() {
        let _ = std::fs::remove_file(&new);
    }
    r
}

/// Folder of a downloaded exe that updated itself; its old version is still there.
const UPDATED_DIR: &str = "updated_dir";

fn cleanup_old_copies() {
    let p = paths::get();
    let updated = settings::get_str(UPDATED_DIR).map(PathBuf::from);
    for dir in [Some(p.install_dir()), p.exe.parent().map(PathBuf::from), updated.clone()].into_iter().flatten() {
        for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let n = e.file_name().to_string_lossy().to_lowercase();
            if n.starts_with("pcshield.exe.") && (n.ends_with(".old") || n.ends_with(".new")) {
                let _ = std::fs::remove_file(e.path()); // still running? next start gets it
            }
        }
    }
    if updated.is_some() {
        let _ = settings::save(UPDATED_DIR, Value::Null);
    }
}

pub fn running_installed() -> bool {
    let p = paths::get();
    same_path(&text(&p.exe), &text(&p.install_exe))
}

/// Put (or refresh) this exe in Program Files before a task points at it.
pub fn ensure_installed() -> Result<()> {
    let p = paths::get();
    if running_installed() {
        return Ok(());
    }
    if PIN_FAILED.load(SeqCst) {
        anyhow::bail!("Another program is holding PC Shield's exe open. Close PC Shield, open it again and retry.");
    }
    let mut held = lock(&SELF);
    let mut opened;
    let me = match held.as_mut() {
        Some(f) => f,
        None => {
            opened = File::open(&p.exe).context("Couldn't read PC Shield's own exe")?;
            &mut opened
        }
    };
    me.rewind()?;
    let mine = sha256(&mut *me)?;
    if File::open(&p.install_exe).and_then(sha256).ok() != Some(mine) {
        std::fs::create_dir_all(p.install_dir())?;
        me.rewind()?;
        replace_file(me, &p.install_exe).context("Couldn't copy PC Shield into Program Files")?;
    }
    settings::save("installed_version", json!(VERSION))?;
    Ok(())
}

/// Install an update that was already checked: `new` is in our admin-only folder. Returns the exe to start next -
/// always the Program Files one, because a program could swap the one in Downloads before it starts.
pub fn install_update(new: &Path, version: &str) -> Result<PathBuf> {
    let p = paths::get();
    std::fs::create_dir_all(p.install_dir())?;
    replace_file(&mut File::open(new)?, &p.install_exe).context("Couldn't update the copy in Program Files")?;
    settings::save("installed_version", json!(version))?;
    if !running_installed() {
        unpin_exe();
        // the one they downloaded: nice to have, not needed
        if let Err(e) = File::open(new).and_then(|mut f| replace_file(&mut f, &p.exe)) {
            log(format!("updating {}: {e}", p.exe.display()));
        } else if let Some(d) = p.exe.parent() {
            let _ = settings::save(UPDATED_DIR, json!(text(d)));
        }
    }
    Ok(p.install_exe)
}

pub fn installed_info() -> Value {
    let p = paths::get();
    json!({"path": text(&p.install_exe), "installed": p.install_exe.is_file(),
        "running_installed": running_installed(), "version": settings::get("installed_version")})
}

/// At launch: drop leftovers from an update, refresh the protected copy if this exe is newer, and move tasks made by
/// older versions onto the protected copy.
pub fn startup_maintenance() {
    cleanup_old_copies();
    let have = settings::get_str("installed_version").unwrap_or_default();
    let r = (|| {
        if paths::get().install_exe.is_file() && !running_installed() && !newer(&have, VERSION) {
            ensure_installed()?;
        }
        retarget_tasks()
    })();
    if let Err(e) = r {
        log(format!("startup maintenance: {e:#}"));
    }
}

// ---------------------------------------------------------------- tasks
pub fn task_moved(name: &str) -> bool {
    win::task(name).is_some_and(|t| !same_path(t.execute.trim_matches('"'), &text(&paths::get().install_exe)))
}

pub fn retarget_tasks() -> Result<Vec<String>> {
    let stale: Vec<&str> = TASKS.into_iter().filter(|t| task_moved(t)).collect();
    if stale.is_empty() {
        return Ok(vec![]);
    }
    ensure_installed()?;
    let exe = ps_quote(&text(&paths::get().install_exe));
    let mut moved = vec![];
    for t in stale {
        let name = ps_quote(t);
        match ps_ok(&format!("$ErrorActionPreference='Stop'; $t=Get-ScheduledTask -TaskName {name} -TaskPath '\\'; \
            $t.Actions[0].Execute={exe}; Set-ScheduledTask -InputObject $t | Out-Null; 'ok'")) {
            Ok(()) => moved.push(t.to_string()),
            Err(e) => log(format!("moving task {t}: {e}")),
        }
    }
    if !moved.is_empty() {
        log(format!("tasks now run the protected copy: {}", moved.join(", ")));
    }
    Ok(moved)
}

/// Create a task that runs the protected copy as this user with admin rights. `trigger`: script that sets $t, or "".
pub fn register_task(name: &str, args: &str, trigger: &str, options: &str) -> Result<(), String> {
    ensure_installed().map_err(|e| format!("{e:#}"))?;
    let arg = if args.is_empty() { String::new() } else { format!(" -Argument {}", ps_quote(args)) };
    let trig = if trigger.is_empty() { "" } else { " -Trigger $t" };
    ps_ok(&format!(
        "$ErrorActionPreference='Stop'; $u=[Security.Principal.WindowsIdentity]::GetCurrent().Name; \
         $a=New-ScheduledTaskAction -Execute {exe}{arg}; {trigger}\
         $p=New-ScheduledTaskPrincipal -UserId $u -LogonType Interactive -RunLevel Highest; \
         $s=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries {options}; \
         Register-ScheduledTask -TaskName {name} -Action $a{trig} -Principal $p -Settings $s -Force | Out-Null; 'ok'",
        exe = ps_quote(&text(&paths::get().install_exe)),
        name = ps_quote(name),
    ))
    .map_err(|e| if e.is_empty() { "Windows didn't create the task - run PC Shield as administrator.".into() } else { e })
}

pub fn remove_task(name: &str) -> Result<Value> {
    if win::task(name).is_some() {
        let r = ps(&format!("Unregister-ScheduledTask -TaskName {} -TaskPath '\\' -Confirm:$false", ps_quote(name)));
        if r.code != 0 {
            return Ok(fail(if r.err.trim().is_empty() { "Couldn't remove the task." } else { r.err.trim() }));
        }
    }
    Ok(ok())
}

// ---------------------------------------------------------------- protected data folder
fn icacls(args: &[&str]) -> bool {
    run("icacls", args, Duration::from_secs(120)).code == 0
}

fn restrict(path: &Path, users_read: bool) -> bool {
    let p = text(path);
    let (sys, adm, usr) = (format!("{SYSTEM}:(OI)(CI)F"), format!("{ADMINS}:(OI)(CI)F"), format!("{USERS}:(OI)(CI)RX"));
    let mut args = vec![p.as_str(), "/inheritance:r", "/grant:r", &sys, "/grant:r", &adm];
    if users_read {
        args.extend(["/grant:r", &usr]);
    }
    icacls(&[&p, "/setowner", ADMINS]);
    icacls(&args)
}

/// A folder on another drive that only admins can change. Others can open it, but see nothing of what's put inside
/// unless that says so itself.
pub fn admin_dir(path: &Path) -> io::Result<()> {
    if path.symlink_metadata().is_err() {
        std::fs::create_dir(path)?;
        let p = text(path);
        icacls(&[&p, "/setowner", ADMINS]);
        icacls(&[&p, "/inheritance:r", "/grant:r", &format!("{SYSTEM}:(OI)(CI)F"), "/grant:r", &format!("{ADMINS}:(OI)(CI)F"),
            "/grant:r", &format!("{USERS}:RX")]);
    }
    if win::is_link(path) || !path.is_dir() || !locked(path) {
        return Err(io::Error::other(format!("{} can be changed by other programs. Rename that folder and try again.", path.display())));
    }
    Ok(())
}

/// One file only admins and SYSTEM can read (VPN keys).
pub fn restrict_file(path: &Path) -> bool {
    icacls(&[&text(path), "/inheritance:r", "/grant:r", &format!("{SYSTEM}:F"), "/grant:r", &format!("{ADMINS}:F")])
}

/// An empty folder for the web view's temporary files. The web view runs with the signed-in user's normal rights even
/// when the app is admin, so this is the one folder in here that user can write to. PC Shield itself never reads it,
/// and it's a new one each time, so nothing can be waiting in it.
pub fn webview_dir() -> io::Result<PathBuf> {
    let data = paths::get().data;
    for e in std::fs::read_dir(&data)?.flatten() {
        if e.file_name().to_string_lossy().starts_with("webview") {
            let _ = std::fs::remove_dir_all(e.path()); // still in use? next start gets it
        }
    }
    let dir = data.join(format!("webview-{}", random_hex(4)));
    std::fs::create_dir(&dir)?;
    let (sys, adm, me) = (format!("{SYSTEM}:(OI)(CI)F"), format!("{ADMINS}:(OI)(CI)F"), format!("{SIGNED_IN}:(OI)(CI)F"));
    if icacls(&[&text(&dir), "/inheritance:r", "/grant:r", &sys, "/grant:r", &adm, "/grant:r", &me]) {
        Ok(dir)
    } else {
        Err(io::Error::other("couldn't set up the window's temporary folder"))
    }
}

fn locked(path: &Path) -> bool {
    win::acl_locked(path).unwrap_or_else(|e| {
        log(format!("checking permissions of {}: {e}", path.display()));
        false
    })
}

/// Rename out of the way. Renames a link itself, never what it points to.
fn set_aside(path: &Path) -> io::Result<PathBuf> {
    let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S");
    let new = PathBuf::from(format!("{}.untrusted-{stamp}-{}", path.display(), random_hex(2)));
    std::fs::rename(path, &new)?;
    Ok(new)
}

fn make_dirs() -> io::Result<()> {
    let p = paths::get();
    std::fs::create_dir_all(p.reports())?;
    std::fs::create_dir_all(p.vpn())
}

/// Make ProgramData\PCShield admin-only. A folder that isn't (made before locking, or planted by another program) is
/// moved aside, and only its known data files are carried over.
pub fn secure_data_dir() -> io::Result<()> {
    let data = paths::get().data;
    let mut leftovers = vec![];
    for _ in 0..3 {
        if data.symlink_metadata().is_ok() {
            if !win::is_link(&data) && data.is_dir() && locked(&data) {
                break;
            }
            leftovers.push(set_aside(&data)?);
        }
        std::fs::create_dir(&data)?;
        restrict(&data, true);
        if std::fs::read_dir(&data)?.next().is_none() && locked(&data) {
            break;
        }
        // something got in before the lock: go around again
    }
    if win::is_link(&data) || !locked(&data) {
        return Err(io::Error::other("the data folder couldn't be locked"));
    }
    make_dirs()?;
    restrict(&paths::get().vpn(), false);
    for old in leftovers {
        log(format!("the data folder wasn't admin-only; moved it to {}", old.display()));
        if !win::is_link(&old) {
            copy_known(&old);
        }
        remove_tree(&old);
    }
    Ok(())
}

/// Any program could have written these files, so only take what can't do harm. Not the lists of what to ignore or
/// trust (they'd hide malware), nor what to "put back" in Defender.
fn import(sub: &str, b: Vec<u8>) -> Option<Vec<u8>> {
    const KEEP: [&str; 8] = ["theme", "close_to_tray", "tray_tip_shown", "update_auto", "vpn_default", "footprint",
        "health_flags", "installed_version"];
    match sub {
        "" => {
            let mut all: serde_json::Map<String, Value> = serde_json::from_slice(&b).ok()?;
            all.retain(|k, _| KEEP.contains(&k.as_str()));
            serde_json::to_vec_pretty(&all).ok()
        }
        "vpn" => Some(crate::vpn::without_scripts(&String::from_utf8_lossy(&b)).into_bytes()),
        _ => Some(b),
    }
}

/// Copy only the plain data files we understand - never links, never anything else.
fn copy_known(from: &Path) -> usize {
    let data = paths::get().data;
    let mut copied = 0;
    for (sub, ext) in [("", "json"), ("reports", "json"), ("vpn", "conf")] {
        let dir = if sub.is_empty() { from.to_path_buf() } else { from.join(sub) };
        if win::is_link(&dir) {
            continue;
        }
        for e in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let (src, name) = (e.path(), e.file_name());
            let plain = !win::is_link(&src) && e.metadata().is_ok_and(|m| m.is_file() && m.len() <= 20_000_000);
            let right = src.extension().is_some_and(|x| x.eq_ignore_ascii_case(ext));
            if !plain || !right || (sub.is_empty() && !name.eq_ignore_ascii_case("settings.json")) {
                continue;
            }
            let dst = data.join(sub).join(&name);
            // read + write, not copy: a copy would bring the old file's permissions along
            let Some(b) = std::fs::read(&src).ok().and_then(|b| import(sub, b)) else { continue };
            if !dst.exists() && std::fs::write(&dst, b).is_ok() {
                copied += 1;
            }
        }
    }
    copied
}

/// Delete a moved-aside folder, unless it holds links - then leave it. Never follow them as admin.
fn remove_tree(root: &Path) {
    if win::is_link(root) {
        let _ = std::fs::remove_dir(root).or_else(|_| std::fs::remove_file(root)); // the link, not its target
        return;
    }
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(d).into_iter().flatten().flatten() {
            let p = e.path();
            if win::is_link(&p) {
                return;
            }
            if p.is_dir() {
                stack.push(p);
            }
        }
    }
    let _ = std::fs::remove_dir_all(root);
}

/// 1.2 kept data in %LOCALAPPDATA%\PCShield. Copy it in once, then remove the VPN keys and reports left there.
pub fn migrate_old_data() -> Result<usize> {
    const DONE: &str = "migrated_from_localappdata";
    let old = paths::get().old_data;
    if settings::get_bool(DONE, false) || win::is_link(&old) || !old.is_dir() {
        return Ok(0);
    }
    let copied = copy_known(&old);
    for sub in ["vpn", "reports"] {
        if win::is_link(&old.join(sub)) {
            continue;
        }
        for e in std::fs::read_dir(old.join(sub)).into_iter().flatten().flatten() {
            if !win::is_link(&e.path()) && e.path().is_file() {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
    let _ = std::fs::remove_file(old.join("settings.json"));
    settings::save(DONE, json!(true))?;
    log(format!("moved {copied} file(s) from {}", old.display()));
    crate::vpn::repoint_services(); // a connected tunnel's service still names the old config path
    Ok(copied)
}
