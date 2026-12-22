//! Scans: Microsoft Defender for malware, plus our own checks for unwanted programs (PUPs), tampered Windows
//! settings (PUMs) and suspicious startup items.
mod actions;
mod checks;
mod hold;
mod reports;
mod schedule;

pub use actions::{apply_actions, exclusions, ignored, remove_exclusion};
pub use checks::{check_pums, check_pups, check_startup, clean_resource, defender_detections, open_threats, threat_files, threat_state};
pub use hold::recover;
pub use reports::{current_report, delete_report, get_report, last_report, list_reports, save_report, summarize, MAX_REPORTS};
pub use schedule::{get_schedules, set_schedule};

use crate::util::*;
use crate::{paths, system, win};
use anyhow::Result;
use serde::Serialize;
use serde_json::{json, Value};
use std::path::Path;
use std::sync::{mpsc, Mutex};
use std::time::Duration;

#[derive(Clone, Debug, Default, Serialize)]
pub struct State {
    pub running: bool,
    pub stage: String,
    pub progress: u32,
    pub kind: Option<String>,
    pub started: Option<f64>,
    pub report_id: Option<String>,
    pub error: Option<String>,
    pub step: usize,
    pub steps: usize,
    pub target: Option<String>,
    pub scanned: u64,
    pub total: u64,
    pub rate: u64,
    pub eta: Option<u64>,
    pub pct: Option<f64>,
    pub cancel: bool,
    pub scanned_all: u64,
    pub elapsed: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub background: Option<Value>,
}

static STATE: Mutex<Option<State>> = Mutex::new(None);

fn with<R>(f: impl FnOnce(&mut State) -> R) -> R {
    f(lock(&STATE).get_or_insert_with(State::default))
}

pub fn state() -> State {
    let mut s = with(|s| s.clone());
    if s.running {
        s.elapsed = s.started.map_or(0, |t| (epoch() - t).max(0.0) as u64);
    } else if let Some(bg) = other_scan() {
        let since = bg.get("started").and_then(Value::as_f64).unwrap_or_else(epoch);
        s.background = Some(json!({"kind": bg.get("kind"), "elapsed": (epoch() - since).max(0.0) as u64}));
    }
    s
}

// ---------------------------------------------------------------- one scan at a time, across processes
/// Process start time: together with the ID it names one process for good (Windows reuses IDs).
pub(crate) fn same_process(info: &Value) -> bool {
    let pid = info.get("pid").map_or(0, num) as u32;
    match (win::process_started(pid), info.get("ctime").and_then(Value::as_f64)) {
        (Some(now), Some(then)) => pid != 0 && (now - then).abs() < 2.0,
        _ => false,
    }
}

pub(crate) fn me() -> (u32, f64) {
    let pid = std::process::id();
    (pid, win::process_started(pid).unwrap_or(0.0))
}

/// A scan running in another PC Shield process (a scheduled one), if any.
pub fn other_scan() -> Option<Value> {
    let info: Value = serde_json::from_slice(&std::fs::read(paths::get().scan_lock()).ok()?).ok()?;
    (num(&info["pid"]) != std::process::id() as i64 && same_process(&info)).then_some(info)
}

struct ScanLock;

impl ScanLock {
    fn take(kind: &str) -> ScanLock {
        let (pid, ctime) = me();
        let info = json!({"pid": pid, "ctime": ctime, "kind": kind, "started": epoch()});
        let _ = std::fs::write(paths::get().scan_lock(), info.to_string());
        ScanLock
    }
}

impl Drop for ScanLock {
    fn drop(&mut self) {
        unlock_scan();
    }
}

fn unlock_scan() {
    if other_scan().is_none() {
        let _ = std::fs::remove_file(paths::get().scan_lock());
    }
}

// ---------------------------------------------------------------- live progress
/// Defender has no progress API. Estimate: bytes its engine has read since this step began, against the space used
/// on what's being scanned. Defender skips files it knows are clean, so it often finishes before 100%.
struct Progress {
    stop: mpsc::Sender<()>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Progress {
    fn start(total: u64) -> Progress {
        let (stop, stopped) = mpsc::channel();
        let pid = win::processes().into_iter().find(|p| p.name.eq_ignore_ascii_case("msmpeng.exe")).map(|p| p.pid);
        let base = pid.and_then(win::process_read_bytes);
        with(|s| s.pct = base.map(|_| 0.0)); // no reading possible: the bar just shows "busy"
        let thread = std::thread::spawn(move || {
            let (Some(pid), Some(base)) = (pid, base) else { return };
            let mut samples: Vec<(f64, u64)> = vec![];
            while let Err(mpsc::RecvTimeoutError::Timeout) = stopped.recv_timeout(Duration::from_secs(2)) {
                let Some(cur) = win::process_read_bytes(pid) else { continue };
                let (done, now) = (cur.saturating_sub(base), epoch());
                samples.push((now, done));
                samples.retain(|x| now - x.0 <= 30.0); // speed over the last 30 s
                let (t0, d0) = samples[0];
                let rate = done.saturating_sub(d0) as f64 / (now - t0).max(1.0);
                with(|s| {
                    s.scanned = done;
                    s.rate = rate as u64;
                    s.pct = (total > 0).then(|| (done as f64 / total as f64).min(0.99));
                    s.eta = (rate > 1e6 && done < total).then(|| ((total - done) as f64 / rate) as u64);
                });
            }
        });
        Progress { stop, thread: Some(thread) }
    }
}

impl Drop for Progress {
    fn drop(&mut self) {
        let _ = self.stop.send(());
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        with(|s| s.scanned_all += s.scanned);
    }
}

// ---------------------------------------------------------------- scan
/// A quick scan usually reads a few GB; only used for a rough bar.
const QUICK_TYPICAL: u64 = 6 << 30;

struct Step {
    label: String,
    cmd: String,
    target: String,
    total: u64,
}

fn size_of(path: &str) -> u64 {
    if path.trim_end_matches('\\').len() <= 2 {
        let letter = path.chars().next().unwrap_or(' ').to_ascii_uppercase();
        return win::drives().iter().find(|d| d.letter == letter).map_or(0, |d| d.used);
    }
    if win::is_file(path) {
        return std::fs::metadata(path).map_or(0, |m| m.len());
    }
    let mut total = 0;
    walk_files(Path::new(path), &mut |_, n| {
        total += n;
        !with(|s| s.cancel)
    });
    total
}

fn custom(path: &str, label: String, target: &str) -> Step {
    Step {
        label,
        cmd: format!("Start-MpScan -ScanType CustomScan -ScanPath {}", ps_quote(path)),
        target: target.into(),
        total: size_of(path),
    }
}

fn steps(kind: &str, path: Option<&str>) -> Vec<Step> {
    let quick = |label: &str| Step {
        label: label.into(),
        cmd: "Start-MpScan -ScanType QuickScan".into(),
        target: "Memory & startup".into(),
        total: QUICK_TYPICAL,
    };
    match (kind, path) {
        ("custom", Some(p)) => vec![custom(p, format!("Scanning {p}"), p)],
        ("deep", _) => std::iter::once(quick("Quick pass: memory, startup and common hiding spots"))
            .chain(system::system_drives().iter().map(|d| {
                custom(&format!("{}:\\", d.letter), format!("Scanning every file on {}:", d.letter), &format!("{}:", d.letter))
            }))
            .collect(),
        _ => vec![quick("Quick scan: memory, startup and common malware locations")],
    }
}

fn defender_answers() -> bool {
    win::wmi(system::DEFENDER, "SELECT * FROM MSFT_MpPreference").is_ok()
}

/// Defender restarts itself after some updates. A scan started in that moment fails.
fn wait_for_defender() {
    let end = epoch() + 120.0;
    while !defender_answers() && epoch() < end && !with(|s| s.cancel) {
        std::thread::sleep(Duration::from_secs(2));
    }
}

/// Runs Defender. Returns what the report should say about it ("" = all fine).
fn run_defender(kind: &str, path: Option<&str>) -> String {
    let was_up = defender_answers(); // with another antivirus in charge it may never be
    ps_timeout("Update-MpSignature -ErrorAction SilentlyContinue", Duration::from_secs(300));
    if was_up {
        wait_for_defender();
    }
    let steps = steps(kind, path);
    with(|s| s.steps = steps.len());
    let mut err = String::new();
    for (i, step) in steps.iter().enumerate() {
        if with(|s| s.cancel) {
            break;
        }
        with(|s| {
            s.stage = step.label.clone();
            s.step = i + 1;
            s.target = Some(step.target.clone());
            (s.scanned, s.rate, s.eta, s.total) = (0, 0, None, step.total);
            s.progress = 15 + (65 * i / steps.len()) as u32;
        });
        let watching = Progress::start(step.total);
        let (over, step_over) = mpsc::channel::<()>();
        let r = std::thread::scope(|sc| {
            // A cancel clicked while Defender was still starting finds no scan to stop: keep asking.
            sc.spawn(move || {
                let mut asked = false;
                while let Err(mpsc::RecvTimeoutError::Timeout) = step_over.recv_timeout(Duration::from_secs(2)) {
                    let cancel = with(|s| s.cancel);
                    if cancel && asked {
                        run(&mpcmdrun(), &["-Scan", "-Cancel"], Duration::from_secs(60));
                    }
                    asked = cancel;
                }
            });
            let mut r = ps_timeout(&step.cmd, Duration::from_secs(12 * 3600));
            // 0x800106ba: its service went away (restarting)
            if r.code != 0 && was_up && r.err.to_lowercase().contains("0x800106ba") && !with(|s| s.cancel) {
                std::thread::sleep(Duration::from_secs(3));
                wait_for_defender();
                r = ps_timeout(&step.cmd, Duration::from_secs(12 * 3600));
            }
            drop(over);
            r
        });
        drop(watching);
        if r.code != 0 && !with(|s| s.cancel) {
            log(format!("{}: {}", step.cmd, r.err.trim()));
            let why = r.err.split("\nAt line:").next().unwrap_or("").trim(); // the rest is for programmers
            err = if why.is_empty() { "Defender couldn't finish the scan.".into() } else { why.into() };
        }
    }
    let mut note = err;
    if with(|s| s.cancel) {
        note = format!("Scan was cancelled - results cover only what was checked. {note}").trim().into();
    }
    note
}

/// Defender acts on what it found about 25 seconds later. Wait for that, so the report shows how it ended.
fn settle(start: i64) {
    let ignore = ignored();
    let begun = epoch();
    let pending = || {
        // gone but not in quarantine yet: Defender needs a few more seconds to write that down
        let writing = epoch() < begun + 40.0_f64.min(win::DEFENDER_ACTS_WITHIN.as_secs_f64());
        defender_detections(Some(start)).is_ok_and(|d| {
            d.iter().any(|t| {
                let when = s(t, "when").parse::<chrono::DateTime<chrono::Utc>>().map_or(0, |w| w.timestamp());
                let unfinished = t["resolved"] == json!(false) || (writing && t["gone"] == json!(true));
                unfinished && when >= start - 60 && !ignore.contains(s(t, "id"))
            })
        })
    };
    let end = begun + win::DEFENDER_ACTS_WITHIN.as_secs_f64();
    while epoch() < end && !with(|s| s.cancel) && pending() {
        std::thread::sleep(Duration::from_secs(1));
    }
}

pub fn run_scan(kind: &str, path: Option<&str>) -> Result<Value> {
    let start = epoch();
    let id = format!("{}-{}", chrono::Local::now().format("%Y%m%d-%H%M%S"), random_hex(2));
    let _lock = ScanLock::take(kind);
    with(|s| {
        *s = State {
            running: true,
            kind: Some(kind.into()),
            started: Some(start),
            stage: "Updating threat definitions".into(),
            progress: 5,
            cancel: s.cancel && s.running, // Cancel may have been clicked while this thread was starting
            ..Default::default()
        }
    });
    let mut note = run_defender(kind, path);
    let cancelled = with(|s| s.cancel);
    let stage = |text: &str, progress| with(|s| (s.stage, s.progress) = (text.into(), progress));

    stage("Checking for potentially unwanted programs", 80);
    let pups = check_pups();
    stage("Checking registry and system settings for tampering", 86);
    let pums = check_pums();
    stage("Checking startup items", 92);
    let starts = check_startup();
    stage("Waiting for Defender to deal with what it found", 95);
    settle(start as i64);
    stage("Collecting results", 97);
    let threats = defender_detections(Some(start as i64)).unwrap_or_else(|e| {
        log(format!("reading Defender's results: {e}"));
        note = format!("Couldn't read Defender's results, so threats may be missing from this report. {note}").trim().into();
        vec![]
    });

    let ignore = ignored();
    let detections: Vec<Value> = threats
        .into_iter()
        .chain(pups)
        .chain(pums)
        .chain(starts)
        .map(|mut d| {
            d["state"] = json!(if ignore.contains(s(&d, "id")) {
                "ignored"
            } else if s(&d, "category") == "threat" {
                threat_state(&d)
            } else {
                "found"
            });
            d
        })
        .collect();

    let items = system::installed_programs().len() + checks::rule_count() + system::startup_list().len();
    let mut report = json!({
        "id": id, "kind": kind, "path": path,
        "started": chrono::DateTime::from_timestamp(start as i64, 0).map(|t|
            t.with_timezone(&chrono::Local).format("%Y-%m-%dT%H:%M:%S").to_string()),
        "finished": now_iso(), "duration": (epoch() - start) as u64, "items_checked": items,
        "engine": "Microsoft Defender", "engine_note": note,
        "data_scanned": with(|s| s.scanned_all), "cancelled": cancelled, "detections": detections,
    });
    report["summary"] = summarize(&report);
    save_report(&report)?;
    with(|s| {
        (s.running, s.cancel, s.progress) = (false, false, 100);
        s.stage = "Done".into();
        s.report_id = Some(id);
    });
    Ok(report)
}

pub fn start_scan(kind: &str, path: Option<&str>) -> Value {
    let real_target = kind != "custom" || path.is_some_and(win::exists);
    if !matches!(kind, "quick" | "deep" | "custom") || !real_target {
        return fail("Pick a folder or drive that exists.");
    }
    if other_scan().is_some() {
        return fail("A scheduled scan is already running in the background - its report will show up under Reports when it finishes.");
    }
    // Marked as running right away, so the UI never takes the previous report for this scan's result.
    let already = with(|s| {
        if s.running {
            return true;
        }
        *s = State { running: true, started: Some(epoch()), stage: "Starting".into(), progress: 1, ..Default::default() };
        false
    });
    if already {
        return fail("A scan is already running.");
    }
    let (kind, path) = (kind.to_string(), path.map(String::from));
    std::thread::spawn(move || {
        let r = std::panic::catch_unwind(|| run_scan(&kind, path.as_deref()));
        let why = match r {
            Ok(Ok(_)) => return,
            Ok(Err(e)) => e.to_string(),
            Err(_) => "something unexpected went wrong (details in pcshield.log)".into(),
        };
        log(format!("scan failed: {why}"));
        with(|s| {
            (s.running, s.cancel) = (false, false);
            s.stage = "Failed".into();
            s.error = Some(why);
        });
    });
    ok()
}

pub fn cancel_scan() -> Value {
    let running = with(|s| {
        if s.running {
            s.cancel = true;
            s.stage = "Cancelling...".into();
        }
        s.running
    });
    if !running {
        return fail("No scan is running.");
    }
    run(&mpcmdrun(), &["-Scan", "-Cancel"], Duration::from_secs(60));
    ok()
}

/// Call before the app exits: a scan in progress stops. `hurry`: Windows is shutting down and gives us a few seconds.
pub fn shutdown(hurry: bool) {
    if with(|s| s.running) {
        with(|s| s.cancel = true);
        if !hurry {
            run(&mpcmdrun(), &["-Scan", "-Cancel"], Duration::from_secs(15));
        }
        unlock_scan();
    }
}

/// Scheduled scan (no window). Skipped if one is already running in the app.
pub fn headless_scan(kind: &str) -> Result<()> {
    if other_scan().is_none() {
        run_scan(if kind == "deep" { "deep" } else { "quick" }, None)?;
    }
    Ok(())
}

/// Defender's command-line tool: the newest version in its own folder. Without Defender that folder could be made by
/// anyone, so it has to be Microsoft's own.
pub fn mpcmdrun() -> String {
    let p = paths::get();
    let platform = format!("{}\\Microsoft\\Windows Defender\\Platform", p.program_data);
    let version = |v: &str| v.split(['.', '-']).map(|n| n.parse().unwrap_or(0)).collect::<Vec<u32>>();
    std::fs::read_dir(&platform)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|v| win::is_file(&format!("{platform}\\{v}\\MpCmdRun.exe")))
        .max_by_key(|v| version(v))
        .filter(|v| {
            let exe = format!("{platform}\\{v}\\MpCmdRun.exe");
            win::signatures(&[exe]).into_values().any(|(status, by)| status == "Valid" && by.starts_with("Microsoft "))
        })
        .map_or_else(|| format!("{}\\Windows Defender\\MpCmdRun.exe", p.program_files),
            |v| format!("{platform}\\{v}\\MpCmdRun.exe"))
}
