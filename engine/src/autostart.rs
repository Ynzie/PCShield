//! Start with Windows. Windows skips admin apps in the normal Run list, so this is a sign-in task with admin rights:
//! no prompt, 30 s after sign-in so it doesn't slow boot, straight to the tray.
use crate::util::*;
use crate::{install, win};
use anyhow::Result;
use serde_json::{json, Value};

const TASK: &str = "PC Shield";

pub fn status() -> Value {
    let t = win::task(TASK);
    json!({"enabled": t.is_some(), "path": t.map(|t| t.execute).unwrap_or_default(), "moved": install::task_moved(TASK)})
}

pub fn set_enabled(on: bool) -> Result<Value> {
    let mut r = if on {
        // tasks default to below-normal priority
        install::register_task(TASK, "--startup", "$t=New-ScheduledTaskTrigger -AtLogOn -User $u; $t.Delay='PT30S'; ",
            "-ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -Priority 4")
            .map_or_else(fail, |_| ok())
    } else {
        install::remove_task(TASK)?
    };
    r["enabled"] = json!((r["ok"] == json!(true)) == on);
    Ok(r)
}
