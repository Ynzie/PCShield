//! What a scan looks for besides Defender's own work.
use super::same_process;
use crate::system::{self, rows, DEFENDER};
use crate::tables::WATCHED_EXES;
use crate::util::*;
use crate::win::{self, Hive, RegVal};
use crate::{paths, trust};
use anyhow::Result;
use serde_json::{json, Value};
use std::collections::HashMap;

enum Bad {
    Is(u32),
    OneOrTwo,
    AnyText,
    /// Anything but the Windows default.
    Shell,
    Userinit,
}
use Bad::*;

enum Fix {
    Delete,
    Num(u32),
    Shell,
    Userinit,
}

struct Rule {
    hive: Hive,
    path: &'static str,
    name: &'static str,
    bad: Bad,
    title: &'static str,
    fix: Fix,
}

const USER_POLICY: &str = r"Software\Microsoft\Windows\CurrentVersion\Policies\System";
const PC_POLICY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
const EXPLORER: &str = r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer";
const DEF_POL: &str = r"SOFTWARE\Policies\Microsoft\Windows Defender";
const DEF_RTP: &str = r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection";
const WINLOGON: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
const IFEO: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";

const fn rule(hive: Hive, path: &'static str, name: &'static str, bad: Bad, title: &'static str, fix: Fix) -> Rule {
    Rule { hive, path, name, bad, title, fix }
}

use Hive::{HKCU, HKLM};
#[rustfmt::skip]
static RULES: [Rule; 17] = [
    rule(HKCU, USER_POLICY, "DisableTaskMgr", Is(1), "Task Manager disabled by policy", Fix::Delete),
    rule(HKLM, PC_POLICY, "DisableTaskMgr", Is(1), "Task Manager disabled by policy", Fix::Delete),
    rule(HKCU, USER_POLICY, "DisableRegistryTools", Is(1), "Registry Editor disabled by policy", Fix::Delete),
    rule(HKLM, PC_POLICY, "DisableRegistryTools", Is(1), "Registry Editor disabled by policy", Fix::Delete),
    rule(HKCU, r"Software\Policies\Microsoft\Windows\System", "DisableCMD", OneOrTwo, "Command Prompt disabled by policy", Fix::Delete),
    rule(HKCU, EXPLORER, "NoRun", Is(1), "Run dialog disabled by policy", Fix::Delete),
    rule(HKCU, EXPLORER, "NoControlPanel", Is(1), "Control Panel disabled by policy", Fix::Delete),
    rule(HKCU, EXPLORER, "NoFolderOptions", Is(1), "Folder Options disabled by policy", Fix::Delete),
    rule(HKLM, PC_POLICY, "EnableLUA", Is(0), "User Account Control (UAC) turned off", Fix::Num(1)),
    rule(HKLM, PC_POLICY, "ConsentPromptBehaviorAdmin", Is(0), "UAC prompts silently auto-approved", Fix::Num(5)),
    rule(HKLM, DEF_POL, "DisableAntiSpyware", Is(1), "Microsoft Defender disabled by policy", Fix::Delete),
    rule(HKLM, DEF_RTP, "DisableRealtimeMonitoring", Is(1), "Defender real-time protection disabled by policy", Fix::Delete),
    rule(HKLM, DEF_RTP, "DisableBehaviorMonitoring", Is(1), "Defender behavior monitoring disabled by policy", Fix::Delete),
    rule(HKLM, r"SOFTWARE\Policies\Microsoft\Windows NT\SystemRestore", "DisableSR", Is(1), "System Restore disabled by policy", Fix::Delete),
    rule(HKLM, WINLOGON, "Shell", Shell, "Windows shell replaced (Winlogon Shell)", Fix::Shell),
    rule(HKLM, WINLOGON, "Userinit", Userinit, "Extra program injected into sign-in (Winlogon Userinit)", Fix::Userinit),
    rule(HKCU, r"Software\Microsoft\Windows\CurrentVersion\Internet Settings", "AutoConfigURL", AnyText, "Web traffic routed through a proxy script", Fix::Delete),
];

pub fn rule_count() -> usize {
    RULES.len() + WATCHED_EXES.len()
}

fn userinit() -> String {
    format!("{}\\userinit.exe", paths::get().system32)
}

fn is_bad(bad: &Bad, v: &RegVal) -> bool {
    let text = || v.to_string().trim().to_lowercase();
    match bad {
        Is(n) => *v == RegVal::Dword(*n),
        OneOrTwo => matches!(v, RegVal::Dword(1 | 2)),
        AnyText => !text().is_empty(),
        Shell => !["", "explorer.exe", &format!("{}\\explorer.exe", paths::get().windows.to_lowercase())]
            .contains(&text().as_str()),
        Userinit => {
            let t = text();
            let t = expand_env(t.trim_matches([',', ' '])).to_lowercase();
            t != "userinit.exe" && t != userinit().to_lowercase()
        }
    }
}

pub fn check_pums() -> Vec<Value> {
    let mut found = vec![];
    for r in &RULES {
        let Some(v) = win::reg_get(r.hive, r.path, r.name).filter(|v| is_bad(&r.bad, v)) else { continue };
        found.push(json!({"id": rule_id(r), "category": "pum", "name": r.title,
            "location": format!("{}\\{}\\{} = {v}", r.hive.name(), r.path, r.name), "fix": rule_fix(r)}));
    }
    for exe in WATCHED_EXES {
        let path = ifeo(exe);
        let Some(dbg) = win::reg_get(HKLM, &path, "Debugger").map(|v| v.to_string()).filter(|d| !d.is_empty()) else { continue };
        let (status, signer) = trust::identify(&system::exe_from_command(&dbg), "Path");
        if trust::is_trusted(&signer, &status) && !SIGN_IN_SCREEN.contains(exe) && !runs_something_else(&dbg, &signer) {
            continue; // e.g. Process Explorer replacing Task Manager
        }
        let note = if signer.is_empty() {
            "Points to an unsigned or missing program.".to_string()
        } else {
            format!("Points to a program signed by {signer} ({status}).")
        };
        found.push(json!({"id": ifeo_id(exe), "category": "pum",
            "name": format!("{exe} hijacked (Image File Execution Options)"),
            "location": format!("HKLM\\{path}\\Debugger = {dbg}"), "signer": signer, "sig_status": status, "note": note,
            "fix": ifeo_fix(exe)}));
    }
    found.extend(check_hosts());
    found.extend(check_defender_exclusions());
    found
}

fn rule_id(r: &Rule) -> String {
    format!("pum|{}\\{}|{}", r.hive.name(), r.path, r.name)
}
fn rule_fix(r: &Rule) -> Value {
    let action = match r.fix {
        Fix::Delete => json!("delete"),
        Fix::Num(n) => json!(["set", n]),
        Fix::Shell => json!(["set", "explorer.exe"]),
        Fix::Userinit => json!(["set", format!("{},", userinit())]),
    };
    json!({"hive": r.hive.name(), "path": r.path, "name": r.name, "action": action})
}
fn ifeo(exe: &str) -> String {
    format!("{IFEO}\\{exe}")
}
fn ifeo_id(exe: &str) -> String {
    format!("pum|IFEO|{exe}")
}
fn ifeo_fix(exe: &str) -> Value {
    json!({"hive": "HKLM", "path": ifeo(exe), "name": "Debugger", "action": "delete"})
}

/// How to undo a registry finding. Looked up by the finding's ID instead of read from the report: the report could
/// have been planted before PC Shield first ran, and this writes to the registry as admin.
pub(super) fn registry_fix(id: &str) -> Option<Value> {
    let rule = RULES.iter().find(|r| rule_id(r) == id).map(rule_fix);
    rule.or_else(|| WATCHED_EXES.iter().find(|e| ifeo_id(e) == id).map(|e| ifeo_fix(e)))
}

/// These can be opened from the sign-in screen, as SYSTEM. Nothing has a good reason to replace them.
const SIGN_IN_SCREEN: [&str; 6] = ["utilman.exe", "sethc.exe", "osk.exe", "magnify.exe", "narrator.exe", "displayswitch.exe"];

/// cmd.exe and friends are signed by Microsoft, but as a "debugger" they are a classic backdoor - also when renamed,
/// so none of Windows' own programs count.
fn runs_something_else(cmd: &str, signer: &str) -> bool {
    if signer.starts_with("Microsoft Windows") {
        return true;
    }
    let exe = base_name(&system::exe_from_command(cmd)).to_lowercase();
    ["cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe",
        "regsvr32.exe", "explorer.exe", "taskmgr.exe"].contains(&exe.as_str())
}

/// Blocking security sites at all, or sending major sites to some other server, is what malware does. Blocking
/// (0.0.0.0) anything else is a privacy list.
fn check_hosts() -> Option<Value> {
    const SECURITY: [&str; 13] = ["defender", "malwarebytes", "windowsupdate", "update.microsoft", "virustotal",
        "avast.com", "norton.com", "mcafee.com", "kaspersky", "eset.com", "bitdefender", "wdcp.microsoft", "smartscreen"];
    const MAJOR: [&str; 10] =
        ["google", "bank", "paypal", "microsoft", "facebook", "amazon", "apple", "chase", "wellsfargo", "usaa"];
    let raw = std::fs::read(paths::get().hosts).ok()?;
    let mut sus = vec![];
    for line in String::from_utf8_lossy(&raw).lines() {
        let line = line.trim_start_matches('\u{feff}').split('#').next().unwrap_or("");
        let mut words = line.split_whitespace();
        let Some(ip) = words.next() else { continue };
        for host in words.map(str::to_lowercase) {
            let has = |list: &[&str]| {
                list.iter().any(|k| match k.strip_suffix(".com") {
                    // whole site names: "eset.com" must not match "reset.com"
                    Some(_) => host == *k || host.ends_with(&format!(".{k}")),
                    None => host.contains(k),
                })
            };
            let blocked = ["0.0.0.0", "127.0.0.1", "::1", "::"].contains(&ip);
            if has(&SECURITY) || (!blocked && has(&MAJOR)) {
                sus.push(format!("{host} -> {ip}"));
            }
        }
    }
    (!sus.is_empty()).then(|| {
        json!({"id": "pum|hosts", "category": "pum", "name": format!("Hosts file redirects {} security/major site(s)", sus.len()),
            "location": sus[..sus.len().min(5)].join(", "), "fix": {"action": "hosts"}})
    })
}

fn check_defender_exclusions() -> Vec<Value> {
    let Some(pref) = rows(DEFENDER, "SELECT * FROM MSFT_MpPreference").into_iter().next() else { return vec![] };
    let mut found = vec![];
    for kind in ["Path", "Process", "Extension"] {
        for ex in pref.get(&format!("Exclusion{kind}")).map(strings).unwrap_or_default() {
            if ex.is_empty() || ex.contains("N/A") {
                continue;
            }
            let (status, signer) =
                if kind == "Extension" { ("Unknown".into(), String::new()) } else { trust::identify(&ex, kind) };
            if trust::is_trusted(&signer, &status) {
                continue; // e.g. game anti-cheat excluding its own folder
            }
            let who = if signer.is_empty() {
                "Couldn't tell which program this belongs to (folder empty, missing, unsigned, or too big to check).".into()
            } else {
                format!("Belongs to {signer} (signature: {status}).")
            };
            found.push(json!({"id": format!("pum|defex|{kind}|{ex}"), "category": "pum",
                "name": format!("Defender skips this {}", kind.to_lowercase()), "location": ex,
                "fix": {"action": "defex", "kind": kind, "value": ex}, "signer": signer, "sig_status": status,
                "note": format!("{who} Malware often adds itself here - remove it unless you or a program you trust added it.")}));
        }
    }
    found
}

pub fn check_pups() -> Vec<Value> {
    system::installed_programs()
        .iter()
        .filter_map(|p| {
            let m = system::match_bloat(&p.name, &p.publisher).filter(|m| m.level == "pup")?;
            Some(json!({"id": format!("pup|{}", p.name), "category": "pup", "name": p.name,
                "location": format!("{} - {}", m.category, p.publisher), "note": m.advice,
                "fix": {"action": "uninstall", "kind": "win32", "ident": p.id}}))
        })
        .collect()
}

pub fn check_startup() -> Vec<Value> {
    system::startup_entries()
        .iter()
        .filter(|s| s.suspicious)
        .map(|s| json!({"id": format!("startup|{}", s.id), "category": "startup", "name": s.name,
            "location": s.command, "note": format!("{}.", s.why), "fix": {"action": "disable_startup", "ident": s.id}}))
        .collect()
}

// ---------------------------------------------------------------- Defender's findings
/// "file:_C:\x.exe" / "containerfile:_C:\a.zip->(Zip)b.exe" -> readable path
pub fn clean_resource(part: &str) -> &str {
    let p = part.trim();
    match p.split_once(":_") {
        Some((kind, rest)) if !kind.is_empty() && kind.bytes().all(|b| b.is_ascii_alphabetic()) => rest,
        _ => p,
    }
}

/// The files behind a threat, as full paths.
pub fn threat_files(det: &Value, must_exist: bool) -> Vec<String> {
    s(det, "location")
        .split(';')
        .map(|p| file_part(p).to_string())
        .filter(|p| p.len() > 2 && p.as_bytes()[1] == b':' && (!must_exist || win::exists(p)))
        .collect()
}

fn status_text(n: i64) -> String {
    match n {
        0 => "Unknown", 1 => "Detected", 2 => "Cleaned", 3 => "Quarantined", 4 => "Removed", 5 => "Allowed",
        6 => "Blocked", 7 => "Restored", 102 => "Quarantine failed", 103 => "Remove failed", 104 => "Allow failed", 105 => "Abandoned",
        106 => "Not removed yet",
        107 => "Block failed",
        n => return n.to_string(),
    }
    .into()
}

fn severity(n: i64) -> &'static str {
    match n {
        1 => "Low",
        2 => "Moderate",
        4 => "High",
        5 => "Severe",
        _ => "Unknown",
    }
}

/// The file in one of Defender's resources: "C:\a.zip->b.exe" is a.zip, "C:\x.exe|https://...|pid:1" is x.exe.
fn file_part(resource: &str) -> &str {
    clean_resource(resource).split("->").next().unwrap_or("").split('|').next().unwrap_or("").trim()
}

/// "pid:30460,ProcessStart:134245785656855290": a program that was running when Defender saw it.
fn is_process(resource: &str) -> bool {
    clean_resource(resource).starts_with("pid:")
}

/// A file that was on a drive that's still here and is gone, or a program that has closed. Anything else can't be told.
fn is_gone(resource: &str) -> bool {
    if let Some(p) = clean_resource(resource).strip_prefix("pid:") {
        let (pid, start) = p.split_once(",ProcessStart:").unwrap_or((p, ""));
        let (Ok(pid), Ok(start)) = (pid.trim().parse::<u32>(), start.trim().parse::<u64>()) else { return false };
        let started = start as f64 / 1e7 - 11_644_473_600.0; // counted from 1601
        return !same_process(&json!({"pid": pid, "ctime": started}));
    }
    let kind = resource.split(":_").next().unwrap_or("");
    matches!(kind, "file" | "containerfile" | "webfile") && win::gone(file_part(resource))
}

/// Every threat Defender knows about, newest first, one entry each. Defender keeps calling a threat "active" after its
/// file was deleted, until something scans that place again, so its word alone isn't enough.
fn threats() -> Result<Vec<(i64, Value)>> {
    const DEALT_WITH: [i64; 4] = [2, 3, 4, 6];
    const UNRESOLVED: [i64; 6] = [1, 102, 103, 105, 106, 107];
    const ALLOWED: [i64; 2] = [5, 7]; // 7: restored from quarantine
    let known: HashMap<i64, Obj> = win::wmi(DEFENDER, "SELECT * FROM MSFT_MpThreat")?
        .into_iter()
        .map(|t| (t.get("ThreatID").map_or(0, num), t))
        .collect();
    let active = |id: i64| known.get(&id).is_some_and(|t| t.get("IsActive") == Some(&json!(true)));
    let mut found: HashMap<i64, Vec<(i64, i64, Vec<String>)>> = known.keys().filter(|id| active(**id)).map(|id| (*id, vec![])).collect();
    for r in win::wmi(DEFENDER, "SELECT * FROM MSFT_MpThreatDetection")? {
        let when = r.get("InitialDetectionTime").and_then(cim_time).map_or(0, |t| t.timestamp());
        found.entry(r.get("ThreatID").map_or(0, num)).or_default().push((
            when,
            r.get("ThreatStatusID").map_or(0, num),
            r.get("Resources").map(strings).unwrap_or_default(),
        ));
    }
    let mut out = vec![];
    for (id, mut rows) in found {
        rows.sort_by_key(|r| std::cmp::Reverse(r.0));
        let is_open = |(_, status, files): &(i64, i64, Vec<String>)| {
            // 106 isn't documented: seen right after a definitions update, with the file still there
            let left = UNRESOLVED.contains(status) || (active(id) && !ALLOWED.contains(status) && !DEALT_WITH.contains(status));
            left && (files.is_empty() || !files.iter().all(|f| is_gone(f)))
        };
        // the same threat can sit in several places: it's open while any of them is
        let still: Vec<_> = rows.iter().filter(|r| is_open(r)).collect();
        let open = !still.is_empty() || rows.is_empty();
        let shown = if still.is_empty() { rows.iter().take(1).collect() } else { still };
        let (when, status) = shown.first().map_or((0, 1), |r| (r.0, r.1));
        let mut files: Vec<&str> = vec![];
        for f in shown.iter().flat_map(|r| &r.2).filter(|f| !open || !is_gone(f)) {
            let f = if is_process(f) { "a program that's still running" } else { clean_resource(f) };
            if !files.contains(&f) && (open || !f.starts_with("a program")) {
                files.push(f);
            }
        }
        let gone = !open && UNRESOLVED.contains(&status);
        let threat = known.get(&id);
        let name = threat.and_then(|t| t.get("ThreatName")?.as_str()).map_or(format!("Threat {id}"), String::from);
        out.push((when, json!({"id": format!("threat|{id}"), "category": "threat", "name": name,
            "location": files.join("; "),
            "severity": severity(threat.and_then(|t| t.get("SeverityID")).map_or(0, num)),
            "status_text": if gone { "No longer there".into() } else { status_text(status) },
            "resolved": !open, "gone": gone, "allowed": !open && ALLOWED.contains(&status),
            "when": chrono::DateTime::from_timestamp(when, 0).map(|t| t.to_rfc3339()),
            "fix": {"action": "remove_threat", "threat_id": id.to_string()}})));
    }
    out.sort_by_key(|t| std::cmp::Reverse(t.0));
    Ok(out)
}

/// With `since` (seconds since 1970), older ones only show if they still need dealing with.
pub fn defender_detections(since: Option<i64>) -> Result<Vec<Value>> {
    Ok(threats()?
        .into_iter()
        .filter(|(when, t)| t["resolved"] == json!(false) || since.is_none_or(|s| *when >= s - 60))
        .map(|t| t.1)
        .collect())
}

/// Threats that still need the user: not dealt with, not allowed in Windows Security and not excluded here.
pub fn open_threats() -> Result<Vec<Value>> {
    let ignored = super::ignored();
    Ok(threats()?
        .into_iter()
        .map(|t| t.1)
        .filter(|t| t["resolved"] == json!(false) && !ignored.contains(s(t, "id")))
        .collect())
}

/// What a report calls a threat Defender has finished with.
pub fn threat_state(t: &Value) -> &'static str {
    match (&t["allowed"], &t["gone"], &t["resolved"]) {
        (Value::Bool(true), ..) => "ignored",
        (_, Value::Bool(true), _) => "fixed",
        (.., Value::Bool(true)) => "quarantined",
        _ => "found",
    }
}
