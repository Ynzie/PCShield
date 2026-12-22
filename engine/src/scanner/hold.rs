//! Review mode. During our scan Defender only reports, so the user decides what happens; afterwards its settings go
//! back exactly as they were. What to put back is saved to disk first, for the next launch after a crash. In case
//! nobody opens PC Shield again, a small Windows task puts Defender back too.
use super::{me, same_process};
use crate::system::DEFENDER;
use crate::util::*;
use crate::{paths, settings, win};
use serde_json::{json, Value};
use std::sync::Mutex;
use std::time::Duration;

pub const LEVELS: [&str; 4] = ["Low", "Moderate", "High", "Severe"];
const NO_ACTION: i64 = 9;
const KEY: &str = "defender_hold";
const SAFETY_TASK: &str = "PC Shield Restore Defender";

/// "all" = ask before acting on anything (default), "severe" = quarantine severe ones only, "auto" = Defender decides.
pub fn review_mode() -> String {
    settings::get_str("review_mode").unwrap_or_else(|| "all".into())
}

/// How many parts of this process rely on the hold right now, and what to put back after the last one. Kept here as
/// well as on disk, so losing the file doesn't leave Defender in report-only mode.
static USERS: Mutex<(u32, Value)> = Mutex::new((0, Value::Null));

/// One PC Shield process at a time changes Defender's settings.
fn between_processes() -> Option<std::fs::File> {
    settings::file_lock("hold.lock", Duration::from_secs(60))
}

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
    if users.0 > 0 {
        users.0 += 1;
        return Some(Held { ok: true, err: String::new(), counted: true });
    }
    let _between = between_processes();
    let left = settings::get(KEY);
    if !left.is_null() {
        if num(&left["pid"]) != std::process::id() as i64 && same_process(&left) {
            return None; // a scheduled scan is holding; it will put things back
        }
        // from a crash: never take its "report only" for the user's own setting
        if !restore(&left) {
            return Some(Held { ok: false, err: "Defender isn't answering.".into(), counted: false });
        }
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
    *users = (1, hold.clone());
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
        users.0 = users.0.saturating_sub(1);
        if users.0 == 0 {
            restore_ours(&mut users);
        }
    }
}

fn restore_ours(users: &mut (u32, Value)) {
    users.0 = 0;
    let h = std::mem::take(&mut users.1);
    if !h.is_null() {
        let _between = between_processes();
        restore(&h);
    }
}

pub(super) fn release_ours() {
    restore_ours(&mut lock(&USERS));
}

/// For a scan: if PC Shield is busy quarantining something in another process, wait for it. Sharing its hold would
/// end ours halfway.
pub(super) fn hold_for_scan(mode: &str) -> Option<Held> {
    for _ in 0..600 {
        let h = hold_actions(mode);
        if h.is_some() || mode == "auto" {
            return h;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    Some(Held { ok: false, err: "Another PC Shield was still busy with Defender.".into(), counted: false })
}

/// Script that makes a task that puts Defender back if this process ends without doing it: killed, signed out, or the
/// PC turned off. It looks at startup, at sign-in and every half hour. If it can't be made the scan still runs.
fn safety_net(h: &Value) -> String {
    let undo = format!(
        "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"$p=Get-Process -Id {pid} -ErrorAction SilentlyContinue; \
         if ($p -and [math]::Abs(($p.StartTime.ToUniversalTime()-[datetime]'1970-01-01').TotalSeconds-{ctime}) -lt 2) {{ exit }}; \
         {undo} Unregister-ScheduledTask -TaskName '{SAFETY_TASK}' -Confirm:$false\"",
        pid = num(&h["pid"]),
        ctime = h["ctime"].as_f64().unwrap_or(0.0),
        undo = undo_commands(h),
    );
    format!(
        "try {{ $a=New-ScheduledTaskAction -Execute {} -Argument {}; \
         $t=(New-ScheduledTaskTrigger -AtStartup),(New-ScheduledTaskTrigger -AtLogOn),(New-ScheduledTaskTrigger -Once \
         -At (Get-Date).AddMinutes(30) -RepetitionInterval (New-TimeSpan -Minutes 30)); \
         $p=New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -RunLevel Highest; \
         $s=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable; \
         Register-ScheduledTask -TaskName '{SAFETY_TASK}' -Action $a -Trigger $t -Principal $p -Settings $s -Force \
         -ErrorAction Stop | Out-Null }} catch {{}};",
        ps_quote(&paths::get().powershell()),
        ps_quote(&undo),
    )
}

/// Tries every level even if one fails, and again if Defender is just restarting. Ends the script with an error if
/// some level still didn't go back.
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
    let each: String = strings(&h["hold"])
        .iter()
        .filter(|l| LEVELS.contains(&l.as_str()))
        .map(|l| match name(num(&h["prev"][field(l)])) {
            Some(n) => format!("try {{ Set-MpPreference -{l}ThreatDefaultAction {n} }} catch {{ $bad=$_ }}; "),
            None => format!("try {{ Remove-MpPreference -{l}ThreatDefaultAction }} catch {{ $bad=$_ }}; "),
        })
        .collect();
    format!("$ErrorActionPreference='Stop'; foreach ($i in 1..5) {{ $bad=$null; {each}if (-not $bad) {{ break }}; \
        if ($i -lt 5) {{ Start-Sleep 4 }} }}; if ($bad) {{ throw $bad }};")
}

fn restore(h: &Value) -> bool {
    let r = ps(&format!("{} Unregister-ScheduledTask -TaskName '{SAFETY_TASK}' -Confirm:$false \
        -ErrorAction SilentlyContinue; exit 0", undo_commands(h)));
    let done = r.code == 0;
    if !done {
        log(format!("putting Defender back failed: {}", r.err.trim()));
    }
    let saved = settings::get(KEY);
    if saved.is_null() || (&saved["pid"], &saved["ctime"]) == (&h["pid"], &h["ctime"]) {
        // If it failed, keep it, owned by nobody, so the next launch tries again.
        let mut next = if done { Value::Null } else { h.clone() };
        if !done {
            next["pid"] = json!(0);
        }
        if let Err(e) = settings::save(KEY, next) {
            log(format!("saving Defender's hold: {e}"));
        }
    }
    done
}

/// At startup: undo a hold left behind by a crash or reboot mid-scan.
pub fn recover() {
    if settings::get(KEY).is_null() {
        return;
    }
    let _between = between_processes();
    let h = settings::get(KEY);
    if !h.is_null() && !same_process(&h) {
        restore(&h);
    }
}
