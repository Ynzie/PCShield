//! Scheduled scans (Task Scheduler).
use crate::util::*;
use crate::{install, win};
use anyhow::Result;
use serde_json::{json, Value};

const TASKS: [(&str, &str); 2] = [("quick", "PC Shield Quick Scan"), ("deep", "PC Shield Deep Scan")];

pub fn get_schedules() -> Value {
    let mut out = Obj::new();
    for (kind, name) in TASKS {
        out.insert(kind.into(), win::task(name).map_or(Value::Null, |t| {
            json!({"Next": t.next, "Last": t.last, "Start": t.start, "Weekly": t.weekly, "Days": t.days, "Enabled": t.enabled})
        }));
    }
    out.into()
}

fn valid_time(t: &str) -> bool {
    t.split_once(':').is_some_and(|(h, m)| {
        let n = |x: &str, max| x.len() <= 2 && x.bytes().all(|b| b.is_ascii_digit()) && x.parse::<u32>().is_ok_and(|n| n < max);
        n(h, 24) && m.len() == 2 && n(m, 60)
    })
}

pub fn set_schedule(kind: &str, on: bool, freq: &str, day: &str, time: &str) -> Result<Value> {
    let Some((_, name)) = TASKS.iter().find(|t| t.0 == kind) else { return Ok(fail("Unknown scan type.")) };
    if !on {
        return install::remove_task(name);
    }
    if !valid_time(time) {
        return Ok(fail("Pick a time."));
    }
    let day = match day.to_uppercase().as_str() {
        "MON" => "Monday",
        "TUE" => "Tuesday",
        "WED" => "Wednesday",
        "THU" => "Thursday",
        "FRI" => "Friday",
        "SAT" => "Saturday",
        _ => "Sunday",
    };
    let trigger = if freq == "daily" {
        format!("$t=New-ScheduledTaskTrigger -Daily -At '{time}'; ")
    } else {
        format!("$t=New-ScheduledTaskTrigger -Weekly -DaysOfWeek {day} -At '{time}'; ")
    };
    let made = install::register_task(name, &format!("--scan {kind}"), &trigger,
        "-StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Hours 12) -MultipleInstances IgnoreNew");
    Ok(made.map_or_else(fail, |_| ok()))
}
