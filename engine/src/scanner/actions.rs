//! What the user picked for each finding. Nothing changes until they pick something:
//!   fix (quarantine / uninstall / restore default / disable), skip, exclude, unexclude, trust, restore
use super::checks::{registry_fix, threat_files};
use super::reports::{get_report, save_report, summarize};
use super::mpcmdrun;
use crate::system::{self, rows, DEFENDER};
use crate::util::*;
use crate::win::{self, Hive, RegVal};
use crate::{paths, settings, trust};
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::time::Duration;

fn threat_id(det: &Value) -> Result<i64> {
    Some(num(&det["fix"]["threat_id"])).filter(|n| *n != 0).context("This finding has no Defender threat ID.")
}

fn threat_action(id: i64, action: &str) {
    ps(&format!("Add-MpPreference -ThreatIDDefaultAction_Ids {id} -ThreatIDDefaultAction_Actions {action}"));
}

/// Tell Defender to quarantine this threat and have it look at its files again. It acts about 25 seconds later, so wait
/// and see: "done" is only said once the threat is gone.
fn quarantine(det: &Value) -> Result<Value> {
    let id = threat_id(det)?;
    threat_action(id, "Quarantine");
    let all = threat_files(det, false);
    let files: Vec<&String> = all.iter().filter(|f| !win::gone(f)).collect();
    if files.is_empty() && !all.is_empty() {
        return Ok(done("It's already gone."));
    }
    for f in &files {
        ps_timeout(&format!("Start-MpScan -ScanType CustomScan -ScanPath {}", ps_quote(f)), Duration::from_secs(1800));
    }
    if files.is_empty() {
        ps_timeout("Start-MpScan -ScanType QuickScan", Duration::from_secs(3600)); // in memory or the registry
    }
    let active = || {
        rows(DEFENDER, "SELECT * FROM MSFT_MpThreat")
            .iter()
            .any(|t| t.get("ThreatID").map(num) == Some(id) && t.get("IsActive") == Some(&json!(true)))
    };
    let end = epoch() + win::DEFENDER_ACTS_WITHIN.as_secs_f64();
    loop {
        let still: Vec<&str> = files.iter().map(|f| f.as_str()).filter(|f| !win::gone(f)).collect();
        if still.is_empty() && !(files.is_empty() && active()) {
            return Ok(done("Quarantined - you can restore it from this report if it was a mistake."));
        }
        if epoch() > end {
            return Ok(fail(if still.is_empty() {
                "Defender couldn't remove it yet - restart the PC, or run Windows Security > Scan options > Microsoft \
                    Defender Offline scan."
                    .into()
            } else {
                format!("Defender couldn't quarantine it yet (it may be in use - restart and run a quick scan): {}", still.join(", "))
            }));
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

fn restore(det: &Value) -> Result<Value> {
    let id = threat_id(det)?;
    threat_action(id, "Allow"); // first, or Defender would quarantine it again right away
    std::thread::sleep(win::DEFENDER_ACTS_WITHIN / 25); // it needs a moment to take that in
    let r = run(&mpcmdrun(), &["-Restore", "-Name", s(det, "name")], Duration::from_secs(300));
    if r.code == 0 {
        return Ok(done("Restored and allowed."));
    }
    ps(&format!("Remove-MpPreference -ThreatIDDefaultAction_Ids {id}"));
    let why = format!("{} {}", r.out.trim(), r.err.trim()).trim().to_string();
    Ok(fail(if why.is_empty() { "Defender couldn't restore it.".into() } else { why }))
}

fn exclude_threat(det: &Value) -> Result<()> {
    threat_action(threat_id(det)?, "Allow");
    for f in threat_files(det, true) {
        ps(&format!("Add-MpPreference -ExclusionPath {}", ps_quote(&f)));
    }
    Ok(())
}

fn unexclude_threat(det: &Value) -> Result<()> {
    ps(&format!("Remove-MpPreference -ThreatIDDefaultAction_Ids {}", threat_id(det)?));
    for f in threat_files(det, false) {
        ps(&format!("Remove-MpPreference -ExclusionPath {}", ps_quote(&f)));
    }
    Ok(())
}

fn reset_hosts() -> Result<Value> {
    let hosts = paths::get().hosts;
    let backup = (0..)
        .map(|n| hosts.with_file_name(if n == 0 { "hosts.pcshield.bak".into() } else { format!("hosts.pcshield.{n}.bak") }))
        .find(|b| !b.exists())
        .expect("some name is free");
    std::fs::copy(&hosts, &backup).context("Couldn't back up the hosts file")?;
    let name = base_name(&text(&backup)).to_string();
    std::fs::write(&hosts, format!("# Reset by PC Shield. Previous file saved as {name}\r\n127.0.0.1 localhost\r\n::1 localhost\r\n"))?;
    Ok(done("Hosts file reset (backup saved next to it)."))
}

fn fix(det: &Value) -> Result<Value> {
    let known = registry_fix(s(det, "id"));
    let f = known.as_ref().unwrap_or(&det["fix"]);
    if known.is_none() && f.get("hive").is_some() {
        return Ok(fail("PC Shield doesn't know how to undo this one."));
    }
    let reg = || Hive::parse(s(f, "hive")).context("Unknown registry location.");
    if let Some(set) = f["action"].as_array() {
        let val = match set.get(1) {
            Some(Value::String(t)) => RegVal::str(t),
            Some(v) => RegVal::Dword(num(v) as u32),
            None => bail!("Nothing to fix for this item."),
        };
        win::reg_set(reg()?, s(f, "path"), s(f, "name"), &val)?;
        return Ok(done("Setting restored to the Windows default."));
    }
    match s(f, "action") {
        "remove_threat" => quarantine(det),
        "uninstall" => Ok(system::uninstall(s(f, "kind"), s(f, "ident"))),
        "disable_startup" => {
            system::set_startup(s(f, "ident"), false)?;
            Ok(done("Startup item disabled."))
        }
        "delete" => {
            win::reg_delete(reg()?, s(f, "path"), s(f, "name"))?;
            Ok(done("Setting restored."))
        }
        "defex" => {
            let kind = s(f, "kind");
            if !matches!(kind, "Path" | "Process" | "Extension") {
                bail!("Unknown exclusion type.");
            }
            let r = ps(&format!("Remove-MpPreference -Exclusion{kind} {}", ps_quote(s(f, "value"))));
            Ok(if r.code == 0 { done("Exclusion removed.") } else { fail(r.err.trim()) })
        }
        "hosts" => reset_hosts(),
        _ => Ok(fail("Nothing to fix for this item.")),
    }
}

// ---------------------------------------------------------------- our own exclusion list
fn load() -> Obj {
    settings::get("exclusions").as_object().cloned().unwrap_or_default()
}

fn save(ex: &Obj) -> Result<()> {
    let mut ids: Vec<&String> = ex.keys().collect();
    ids.sort();
    let ids = json!(ids);
    settings::save_many([("exclusions".to_string(), json!(ex)), ("ignored".to_string(), ids)].into_iter().collect())?;
    Ok(())
}

pub fn ignored() -> HashSet<String> {
    strings(&settings::get("ignored")).into_iter().collect()
}

pub fn exclusions() -> Vec<Value> {
    load()
        .into_iter()
        .map(|(id, v)| json!({"id": id, "name": v["name"], "category": v["category"], "location": v["location"], "added": v["added"]}))
        .collect()
}

pub fn remove_exclusion(id: &str) -> Result<Value> {
    let mut ex = load();
    if let Some(v) = ex.remove(id) {
        save(&ex)?;
        if s(&v, "category") == "threat" {
            unexclude_threat(&v)?;
        }
    }
    Ok(ok())
}

fn act(det: &mut Value, action: &str) -> Result<Value> {
    let threat = s(det, "category") == "threat";
    let id = s(det, "id").to_string();
    let (res, state) = match action {
        "skip" => (done("Left alone."), "skipped"),
        "exclude" => {
            if threat {
                exclude_threat(det)?;
            }
            let mut ex = load();
            ex.insert(id, json!({"name": det["name"], "category": det["category"], "location": s(det, "location"),
                "added": now_iso(), "fix": det["fix"]}));
            save(&ex)?;
            (done("Excluded from future scans."), "ignored")
        }
        "unexclude" => {
            if threat {
                unexclude_threat(det)?;
            }
            let mut ex = load();
            ex.remove(&id);
            save(&ex)?;
            (done("No longer excluded."), "found")
        }
        "trust" => {
            let signer = s(det, "signer").to_string();
            if signer.is_empty() || s(det, "sig_status") != "Valid" {
                bail!("Only validly signed items can be trusted by publisher.");
            }
            trust::add(signer.split(',').next().unwrap_or(&signer))?;
            (done(format!("Trusted {signer} - its changes won't be flagged again.")), "trusted")
        }
        "restore" if threat => (restore(det)?, "restored"),
        "fix" => (fix(det)?, if threat { "quarantined" } else { "fixed" }),
        _ => bail!("Unknown action."),
    };
    // "removed": false = its uninstaller was opened but the program is still there
    if res["ok"] == json!(true) && res["removed"] != json!(false) {
        det["state"] = json!(state);
    }
    Ok(res)
}

/// actions: [{"id": finding id, "action": ...}]
pub fn apply_actions(report_id: &str, actions: &[Value]) -> Result<Value> {
    let mut report = get_report(report_id)?;
    let mut results = vec![];
    for item in actions {
        let dets = report["detections"].as_array_mut().context("That report is damaged.")?;
        let Some(det) = dets.iter_mut().find(|d| d["id"] == item["id"]) else { continue };
        let mut res = act(det, s(item, "action")).unwrap_or_else(|e| fail(explain(&e)));
        res["id"] = det["id"].clone();
        res["name"] = det["name"].clone();
        results.push(res);
        // saved after each one: a crash halfway must not lose what was already done
        report["summary"] = summarize(&report);
        save_report(&report)?;
    }
    Ok(json!({"report": report, "results": results}))
}
