//! Scan reports: one JSON file each, newest 100 kept.
use super::checks::{defender_detections, threat_state};
use crate::paths;
use crate::util::*;
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::path::PathBuf;

pub const MAX_REPORTS: usize = 100;

pub fn summarize(report: &Value) -> Value {
    let mut c = json!({"threat": 0, "pup": 0, "pum": 0, "startup": 0, "ignored": 0, "quarantined": 0, "fixed": 0,
        "skipped": 0, "open": 0});
    for d in report["detections"].as_array().into_iter().flatten() {
        let bucket = match s(d, "state") {
            "ignored" | "trusted" => "ignored",
            "quarantined" => "quarantined",
            "fixed" | "restored" => "fixed",
            "skipped" => "skipped",
            _ => "open",
        };
        for k in [s(d, "category"), bucket] {
            if let Some(n) = c.get_mut(k) {
                *n = json!(num(n) + 1);
            }
        }
    }
    c
}

fn file(id: &str) -> Result<PathBuf> {
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        bail!("Report not found.");
    }
    Ok(paths::get().reports().join(format!("{id}.json")))
}

/// Newest first: names start with the date and time.
fn files() -> Vec<PathBuf> {
    let mut f: Vec<PathBuf> = std::fs::read_dir(paths::get().reports())
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect();
    f.sort();
    f.reverse();
    f
}

pub fn save_report(r: &Value) -> Result<()> {
    write_atomic(&file(s(r, "id"))?, &serde_json::to_vec_pretty(r)?).context("Couldn't save the report")?;
    for old in files().into_iter().skip(MAX_REPORTS) {
        let _ = std::fs::remove_file(old);
    }
    Ok(())
}

/// A report with what happened to its undecided threats since, for example in Windows Security.
pub fn current_report(id: &str) -> Result<Value> {
    let mut r = get_report(id)?;
    let waiting = |d: &Value| s(d, "category") == "threat" && s(d, "state") == "found";
    let dets = r["detections"].as_array_mut().context("That report is damaged.")?;
    if dets.iter().any(waiting) {
        let now = defender_detections(None).unwrap_or_default();
        for d in dets.iter_mut().filter(|d| waiting(d)) {
            if let Some(t) = now.iter().find(|t| t["id"] == d["id"] && t["resolved"] == json!(true)) {
                d["state"] = json!(threat_state(t));
                d["status_text"] = t["status_text"].clone();
            }
        }
        r["summary"] = summarize(&r);
    }
    Ok(r)
}

pub fn get_report(id: &str) -> Result<Value> {
    let data = std::fs::read(file(id)?).context("Report not found.")?;
    serde_json::from_slice(&data).context("That report is damaged.")
}

fn row(f: PathBuf) -> Option<Value> {
    let r: Value = serde_json::from_slice(&std::fs::read(f).ok()?).ok()?;
    r["summary"].as_object()?;
    let mut o = Obj::new();
    for k in ["id", "kind", "path", "started", "duration", "summary", "items_checked"] {
        o.insert(k.into(), r[k].clone());
    }
    Some(o.into())
}

pub fn list_reports() -> Vec<Value> {
    files().into_iter().filter_map(row).collect()
}

pub fn last_report() -> Option<Value> {
    let mut last = files().into_iter().find_map(row)?;
    if let Ok(now) = current_report(s(&last, "id")) {
        last["summary"] = now["summary"].clone();
    }
    Some(last)
}

pub fn delete_report(id: &str) -> Result<Value> {
    let _ = std::fs::remove_file(file(id)?);
    Ok(ok())
}
