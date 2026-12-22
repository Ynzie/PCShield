//! Up to the first 2.0 builds, scans switched Defender to "report only" so the user could decide about each threat. That
//! never worked: Defender quarantines what it found about 25 seconds after getting its settings back, even when told to
//! leave that one threat alone. Scans don't touch its settings any more; this puts back what an older version left.
use super::same_process;
use crate::settings;
use crate::util::*;
use serde_json::{json, Value};
use std::time::Duration;

const LEVELS: [&str; 4] = ["Low", "Moderate", "High", "Severe"];
const KEY: &str = "defender_hold";
const SAFETY_TASK: &str = "PC Shield Restore Defender";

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
        .map(|l| match name(num(&h["prev"][format!("{l}ThreatDefaultAction")])) {
            Some(n) => format!("try {{ Set-MpPreference -{l}ThreatDefaultAction {n} }} catch {{ $bad=$_ }}; "),
            None => format!("try {{ Remove-MpPreference -{l}ThreatDefaultAction }} catch {{ $bad=$_ }}; "),
        })
        .collect();
    format!("$ErrorActionPreference='Stop'; foreach ($i in 1..5) {{ $bad=$null; {each}if (-not $bad) {{ break }}; \
        if ($i -lt 5) {{ Start-Sleep 4 }} }}; if ($bad) {{ throw $bad }};")
}

fn restore(h: &Value) {
    let r = ps(&format!("{} Unregister-ScheduledTask -TaskName '{SAFETY_TASK}' -Confirm:$false \
        -ErrorAction SilentlyContinue; exit 0", undo_commands(h)));
    let done = r.code == 0;
    if !done {
        log(format!("putting Defender back failed: {}", r.err.trim()));
    }
    // If it failed, keep it, owned by nobody, so the next launch tries again.
    let mut next = if done { Value::Null } else { h.clone() };
    if !done {
        next["pid"] = json!(0);
    }
    if let Err(e) = settings::save(KEY, next) {
        log(format!("saving Defender's hold: {e}"));
    }
}

/// At startup: undo what an older version's scan left behind after a crash or restart.
pub fn recover() {
    if settings::get(KEY).is_null() {
        return;
    }
    let _between = settings::file_lock("hold.lock", Duration::from_secs(60));
    let h = settings::get(KEY);
    if !h.is_null() && !same_process(&h) {
        restore(&h);
    }
}
