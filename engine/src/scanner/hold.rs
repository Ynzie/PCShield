//! Review mode. During our scan Defender only reports, so the user decides what happens; afterwards its settings go
//! back exactly as they were. What to put back is saved to disk first, for the next launch after a crash. In case the
//! PC restarts and nobody opens PC Shield, a small Windows task puts Defender back at startup.
use super::{me, same_process};
use crate::system::DEFENDER;
use crate::util::*;
use crate::{paths, settings, win};
use serde_json::{json, Value};
use std::sync::Mutex;

pub const LEVELS: [&str; 4] = ["Low", "Moderate", "High", "Severe"];
const NO_ACTION: i64 = 9;
const KEY: &str = "defender_hold";
const SAFETY_TASK: &str = "PC Shield Restore Defender";

/// "all" = ask before acting on anything (default), "severe" = quarantine severe ones only, "auto" = Defender decides.
pub fn review_mode() -> String {
    settings::get_str("review_mode").unwrap_or_else(|| "all".into())
}

/// How many parts of this process rely on the hold right now.
static USERS: Mutex<u32> = Mutex::new(0);

pub struct Held {
    pub ok: bool,
    pub err: String,
    counted: bool,
}

fn field(level: &str) -> String {
    format!("{level}ThreatDefaultAction")
}

fn read_actions() -> Option<Obj> {
    match win::wmi(DEFENDER, "SELECT * FROM MSFT_MpPreference") {
        Ok(rows) => rows.into_iter().next().map(|r| {
            LEVELS.iter().map(|l| (field(l), r.get(&field(l)).cloned().unwrap_or(json!(0)))).collect()
        }),
        Err(e) => {
            log(format!("reading Defender's settings: {e}"));
            None
        }
    }
}

/// Dropping the result puts Defender back. `None` = nothing to hold.
pub fn hold_actions(mode: &str) -> Option<Held> {
    if mode == "auto" {
        return None;
    }
    let mut users = lock(&USERS);
    if *users > 0 {
        *users += 1;
        return Some(Held { ok: true, err: String::new(), counted: true });
    }
    let left = settings::get(KEY);
    if !left.is_null() {
        if num(&left["pid"]) != std::process::id() as i64 && same_process(&left) {
            return None; // a scheduled scan is holding; it will put things back
        }
        restore(&left); // from a crash: never take its "report only" for the user's own setting
    }
    let Some(prev) = read_actions() else {
        return Some(Held { ok: false, err: "Defender's settings couldn't be read.".into(), counted: false });
    };
    let levels: Vec<&str> = LEVELS.into_iter().filter(|l| !(mode == "severe" && *l == "Severe")).collect();
    let (pid, ctime) = me();
    let hold = json!({"prev": prev, "hold": levels, "pid": pid, "ctime": ctime});
    if let Err(e) = settings::save(KEY, hold.clone()) {
        return Some(Held { ok: false, err: format!("Couldn't save Defender's settings first: {e}"), counted: false });
    }
    *users = 1;
    let args: String = levels.iter().map(|l| format!(" -{}ThreatDefaultAction NoAction", l)).collect();
    let r = ps(&format!("{} Set-MpPreference{args}", safety_net(&hold)));
    let applied = r.code == 0
        && read_actions().is_some_and(|now| levels.iter().all(|l| num(&now[&field(l)]) == NO_ACTION));
    let err = match (applied, r.code) {
        (true, _) => String::new(),
        (false, 0) => "Tamper Protection kept Defender's automatic actions on.".into(),
        _ => r.err.trim().to_string(),
    };
    Some(Held { ok: applied, err, counted: true })
}

impl Drop for Held {
    fn drop(&mut self) {
        if !self.counted {
            return;
        }
        let mut users = lock(&USERS);
        *users = users.saturating_sub(1);
        if *users == 0 {
            restore_if_ours();
        }
    }
}

fn restore_if_ours() {
    let h = settings::get(KEY);
    if num(&h["pid"]) == std::process::id() as i64 {
        restore(&h);
    }
}

pub(super) fn release_ours() {
    let mut users = lock(&USERS);
    restore_if_ours();
    *users = 0;
}

/// Script that makes the startup task. If it can't be made the scan still runs.
fn safety_net(h: &Value) -> String {
    let undo = format!(
        "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"$ErrorActionPreference='Stop'; \
         foreach ($i in 1..10) {{ try {{ {} Unregister-ScheduledTask -TaskName '{SAFETY_TASK}' -Confirm:$false; break }} \
         catch {{ Start-Sleep 30 }} }}\"",
        undo_commands(h)
    );
    format!(
        "try {{ $a=New-ScheduledTaskAction -Execute {} -Argument {}; $t=New-ScheduledTaskTrigger -AtStartup; \
         $p=New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -RunLevel Highest; \
         $s=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries; \
         Register-ScheduledTask -TaskName '{SAFETY_TASK}' -Action $a -Trigger $t -Principal $p -Settings $s -Force \
         -ErrorAction Stop | Out-Null }} catch {{}};",
        ps_quote(&paths::get().powershell()),
        ps_quote(&undo),
    )
}

fn undo_commands(h: &Value) -> String {
    let name = |v: i64| match v {
        1 => Some("Clean"),
        2 => Some("Quarantine"),
        3 => Some("Remove"),
        6 => Some("Allow"),
        8 => Some("UserDefined"),
        9 => Some("NoAction"),
        10 => Some("Block"),
        _ => None,
    };
    strings(&h["hold"])
        .iter()
        .filter(|l| LEVELS.contains(&l.as_str()))
        .map(|l| match name(num(&h["prev"][field(l)])) {
            Some(n) => format!("Set-MpPreference -{l}ThreatDefaultAction {n}; "),
            None => format!("Remove-MpPreference -{l}ThreatDefaultAction; "),
        })
        .collect()
}

fn restore(h: &Value) {
    let r = ps(&format!("$ErrorActionPreference='Stop'; {}Unregister-ScheduledTask -TaskName '{SAFETY_TASK}' \
        -Confirm:$false -ErrorAction SilentlyContinue; exit 0", undo_commands(h)));
    let next = if r.code == 0 {
        Value::Null
    } else {
        // Keep it, owned by nobody, so the next launch tries again.
        log(format!("putting Defender back failed: {}", r.err.trim()));
        let mut h = h.clone();
        h["pid"] = json!(0);
        h
    };
    if let Err(e) = settings::save(KEY, next) {
        log(format!("saving Defender's hold: {e}"));
    }
}

/// At startup: undo a hold left behind by a crash or reboot mid-scan.
pub fn recover() {
    let h = settings::get(KEY);
    if !h.is_null() && !same_process(&h) {
        restore(&h);
    }
}
