//! Trusted publishers. Changes that look like tampering (Defender exclusions, hijacked programs...) aren't flagged
//! when the program behind them has a valid digital signature from a publisher on this list. A valid signature
//! can't be faked, so this is safe in a way that matching folder names would not be.
use crate::tables::TRUSTED;
use crate::util::*;
use crate::{settings, system, win};
use serde_json::{json, Value};
use std::path::Path;

pub fn trusted_list() -> Vec<String> {
    match settings::get("trusted_publishers") {
        Value::Array(a) => a.iter().filter_map(|v| v.as_str().map(String::from)).collect(),
        _ => TRUSTED.iter().map(|s| s.to_string()).collect(),
    }
}

fn save(list: Vec<String>) -> anyhow::Result<Value> {
    settings::save("trusted_publishers", json!(list))?;
    Ok(json!({"ok": true, "list": list}))
}

pub fn add(publisher: &str) -> anyhow::Result<Value> {
    let publisher = publisher.trim();
    if publisher.is_empty() {
        return Ok(fail("Enter a publisher name."));
    }
    let mut list = trusted_list();
    if !list.iter().any(|p| p.eq_ignore_ascii_case(publisher)) {
        list.push(publisher.into());
    }
    save(list)
}

pub fn remove(publisher: &str) -> anyhow::Result<Value> {
    save(trusted_list().into_iter().filter(|p| !p.eq_ignore_ascii_case(publisher)).collect())
}

pub fn reset() -> anyhow::Result<Value> {
    save(TRUSTED.iter().map(|s| s.to_string()).collect())
}

/// Whole words only: "Intel" must not trust "Intelligent Tools Ltd".
pub fn is_trusted(signer: &str, status: &str) -> bool {
    let s = signer.trim().to_lowercase();
    status == "Valid"
        && !s.is_empty()
        && trusted_list().iter().map(|p| p.trim().to_lowercase()).any(|p| {
            !p.is_empty() && s.strip_prefix(&p).is_some_and(|rest| !rest.starts_with(char::is_alphanumeric))
        })
}

const MAX_PROGRAMS: usize = 200;
const MAX_FILES: usize = 100_000;

/// The programs behind a path or process name. `None` = too many to check them all, so nothing can be said.
fn files_for(value: &str, kind: &str) -> Option<Vec<String>> {
    let v = expand_env(value.trim().trim_matches('"'));
    if kind == "Process" {
        if is_abs(&v) && win::is_file(&v) {
            return Some(vec![v]);
        }
        let name = base_name(&v).to_lowercase();
        if name.contains(['*', '?']) {
            return Some(vec![]);
        }
        let mut running: Vec<String> =
            win::processes().into_iter().filter(|p| p.name.to_lowercase() == name).filter_map(|p| p.exe).collect();
        running.sort();
        running.dedup();
        return Some(if running.is_empty() { installed_exe(&name) } else { running });
    }
    if win::is_file(&v) {
        return Some(vec![v]);
    }
    // Every program in the folder counts. Stopping early would let one bad file hide behind signed ones.
    let (mut found, mut seen, mut all) = (vec![], 0, true);
    walk_files(Path::new(&v), &mut |p, _| {
        seen += 1;
        let ext = p.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default();
        if matches!(ext.as_str(), "exe" | "sys" | "scr" | "com") {
            found.push(text(p));
        }
        all = seen <= MAX_FILES && found.len() <= MAX_PROGRAMS;
        all
    });
    all.then_some(found)
}

/// A bare process name ("vgc.exe" while the game isn't running): look in System32, then in installed programs' folders.
fn installed_exe(name: &str) -> Vec<String> {
    let sys = format!("{}\\{name}", crate::paths::get().system32);
    if win::is_file(&sys) {
        return vec![sys];
    }
    for prog in system::installed_programs() {
        if !is_abs(&prog.location) {
            continue;
        }
        let mut level = vec![Path::new(&prog.location).to_path_buf()];
        for _ in 0..3 {
            let mut next = vec![];
            for e in level.iter().filter_map(|d| std::fs::read_dir(d).ok()).flatten().flatten() {
                let p = e.path();
                if win::is_link(&p) {
                    continue;
                }
                if p.is_dir() {
                    next.push(p);
                } else if e.file_name().to_string_lossy().to_lowercase() == name {
                    return vec![text(&p)];
                }
            }
            level = next;
        }
    }
    vec![]
}

/// Who signed the programs behind a path or process: (status, signer). "Valid" plus a trusted name only when every
/// one of them is validly signed by a trusted publisher.
pub fn identify(value: &str, kind: &str) -> (String, String) {
    let unknown = || ("Unknown".to_string(), String::new());
    let Some(files) = files_for(value, kind).filter(|f| !f.is_empty()) else { return unknown() };
    let sigs = win::signatures(&files);
    let vals: Vec<(String, String)> =
        files.iter().map(|f| sigs.get(&f.to_lowercase()).cloned().unwrap_or(("?".into(), String::new()))).collect();
    if let Some(bad) = vals.iter().find(|v| v.0 != "Valid") {
        return bad.clone();
    }
    if let Some(other) = vals.iter().find(|v| !is_trusted(&v.1, &v.0)) {
        return other.clone();
    }
    // a game folder can hold Microsoft runtimes next to the game's own programs: name the game
    vals.iter().find(|v| !v.1.to_lowercase().starts_with("microsoft")).or(vals.first()).cloned().unwrap_or_else(unknown)
}
