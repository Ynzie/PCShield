//! Windows privacy switches, remote-access exposure, webcam and microphone use.
use crate::tables::{Toggle, REMOTE_TOOLS, TOGGLES};
use crate::util::*;
use crate::win::{self, Hive, RegVal};
use crate::system;
use anyhow::{bail, Context, Result};
use regex_lite::Regex;
use serde_json::{json, Value};
use std::collections::HashSet;

fn allowed(t: &Toggle) -> bool {
    !t.values.iter().all(|v| win::reg_get(v.hive, v.path, v.name) == Some(RegVal::Dword(v.deny)))
}

pub fn toggles() -> Value {
    TOGGLES
        .iter()
        .map(|t| {
            json!({"id": t.id, "group": t.group, "title": t.title, "desc": t.desc, "allowed": allowed(t),
                "needs_admin": t.values.iter().any(|v| v.hive == Hive::HKLM)})
        })
        .collect()
}

/// (protections on, total)
pub fn score() -> (usize, usize) {
    (TOGGLES.iter().filter(|t| !allowed(t)).count(), TOGGLES.len())
}

fn apply(t: &Toggle, allow: bool) -> std::io::Result<()> {
    for v in t.values {
        match if allow { v.allow } else { Some(v.deny) } {
            Some(n) => win::reg_set(v.hive, v.path, v.name, &RegVal::Dword(n))?,
            None => win::reg_delete(v.hive, v.path, v.name)?,
        }
    }
    Ok(())
}

pub fn set_toggle(id: &str, allow: bool) -> Result<Value> {
    let t = TOGGLES.iter().find(|t| t.id == id).context("Unknown privacy setting.")?;
    apply(t, allow)?;
    Ok(json!({"ok": true, "allowed": allowed(t)}))
}

pub fn set_all(allow: bool) -> Value {
    let errors: Vec<&str> = TOGGLES.iter().filter(|t| apply(t, allow).is_err()).map(|t| t.title).collect();
    json!({"ok": errors.is_empty(), "errors": errors})
}

// ---------------------------------------------------------------- remote access
const TS: &str = r"SYSTEM\CurrentControlSet\Control\Terminal Server";
const RA: &str = r"SYSTEM\CurrentControlSet\Control\Remote Assistance";

fn title_case(s: &str) -> String {
    s.split(' ')
        .map(|w| w.chars().take(1).flat_map(char::to_uppercase).chain(w.chars().skip(1)).collect::<String>())
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn remote_access() -> Value {
    let running: HashSet<String> = win::processes().into_iter().map(|p| p.name.to_lowercase()).collect();
    let progs = system::installed_programs();
    let mut tools: Vec<Value> = vec![];
    let (mut ids, mut procs_seen) = (HashSet::new(), HashSet::new());
    for (key, procs, note) in REMOTE_TOOLS {
        // whole words: "atera" must not match "Collateral"
        let rx = Regex::new(&format!(r"(?i)\b{}\b", regex_lite::escape(key))).unwrap();
        let inst = progs.iter().find(|p| rx.is_match(&p.name));
        let live: Vec<&str> = procs.iter().copied().filter(|p| running.contains(*p)).collect();
        if inst.is_none() && live.is_empty() {
            continue;
        }
        // ScreenConnect and ConnectWise are the same program: list it once
        if inst.is_some_and(|p| ids.contains(&p.id)) || live.iter().any(|p| procs_seen.contains(p)) {
            continue;
        }
        ids.extend(inst.map(|p| p.id.clone()));
        procs_seen.extend(live.iter().copied());
        tools.push(json!({"key": key, "name": inst.map_or_else(|| title_case(key), |p| p.name.clone()),
            "installed": inst.is_some(), "uninstall_id": inst.map(|p| &p.id), "running": !live.is_empty(),
            "processes": live, "note": note}));
    }
    let dword = |path, name| win::reg_get(Hive::HKLM, path, name).and_then(|v| v.as_u64());
    json!({"rdp": dword(TS, "fDenyTSConnections") == Some(0), "assist": dword(RA, "fAllowToGetHelp") == Some(1),
        "tools": tools})
}

pub fn set_windows_remote(which: &str, on: bool) -> Result<Value> {
    match which {
        "rdp" => win::reg_set(Hive::HKLM, TS, "fDenyTSConnections", &RegVal::Dword(!on as u32))?,
        "assist" => win::reg_set(Hive::HKLM, RA, "fAllowToGetHelp", &RegVal::Dword(on as u32))?,
        _ => bail!("Unknown remote access setting."),
    }
    Ok(ok())
}

/// Only closes programs on the remote-tools list.
pub fn kill_tool(names: &[String]) -> Value {
    let known = |n: &str| REMOTE_TOOLS.iter().any(|t| t.1.contains(&n));
    let names: HashSet<String> = names.iter().map(|n| n.to_lowercase()).filter(|n| known(n)).collect();
    let killed = win::processes().iter().filter(|p| names.contains(&p.name.to_lowercase()) && win::kill(p.pid)).count();
    json!({"ok": true, "killed": killed})
}

// ---------------------------------------------------------------- camera / mic
const CONSENT: &str = r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore";

fn capability(cap: &str) -> Result<String> {
    if !matches!(cap, "webcam" | "microphone") {
        bail!("Unknown device.");
    }
    Ok(format!("{CONSENT}\\{cap}"))
}

/// (name to show, full path or package)
fn pretty(app: &str) -> (String, String) {
    if app.contains('#') {
        let path = app.replace('#', "\\");
        return (base_name(&path).to_string(), path);
    }
    let name = app.split('_').next().unwrap_or(app).replace("Microsoft.", "").replace('.', " ");
    (name, app.to_string())
}

fn filetime(ft: u64) -> Option<String> {
    let unix = (ft / 10_000_000) as i64 - 11_644_473_600;
    (ft > 0).then_some(())?;
    Some(chrono::DateTime::from_timestamp(unix, 0)?.with_timezone(&chrono::Local)
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, false))
}

pub fn device_usage(cap: &str) -> Result<Value> {
    let base = capability(cap)?;
    let mut rows = vec![];
    for hive in [Hive::HKCU, Hive::HKLM] {
        for sub in win::reg_subkeys(hive, &base) {
            let apps: Vec<(String, String)> = if sub == "NonPackaged" {
                let np = format!("{base}\\NonPackaged");
                win::reg_subkeys(hive, &np).into_iter().map(|s| (format!("{np}\\{s}"), s)).collect()
            } else {
                vec![(format!("{base}\\{sub}"), sub)]
            };
            for (path, app) in apps {
                let time = |n: &str| win::reg_get(hive, &path, n).and_then(|v| v.as_u64()).unwrap_or(0);
                let (start, stop) = (time("LastUsedTimeStart"), time("LastUsedTimeStop"));
                if start == 0 {
                    continue;
                }
                let (name, full) = pretty(&app);
                rows.push((start, json!({"app": name, "path": full, "last_start": filetime(start),
                    "last_stop": filetime(stop), "active": stop < start})));
            }
        }
    }
    rows.sort_by_key(|r| std::cmp::Reverse(r.0));
    let denied = win::reg_get(Hive::HKCU, &base, "Value").is_some_and(|v| v.as_str() == Some("Deny"));
    Ok(json!({"allowed": !denied, "apps": rows.into_iter().map(|r| r.1).collect::<Vec<_>>()}))
}

pub fn set_device_access(cap: &str, allow: bool) -> Result<Value> {
    win::reg_set(Hive::HKCU, &capability(cap)?, "Value", &RegVal::str(if allow { "Allow" } else { "Deny" }))?;
    Ok(ok())
}
