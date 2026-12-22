//! Shared helpers: running tools, PowerShell, JSON shortcuts, small path functions for Windows-style paths.
use crate::{paths, win};
use serde_json::{Map, Value};
use std::io::Write;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub type Obj = Map<String, Value>;

/// A panic in one call must not lock everyone else out.
pub fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

// ---------------------------------------------------------------- log
static LOG_LOCK: Mutex<()> = Mutex::new(());

/// Errors go here (the windowed exe has no console). Send this file when something breaks.
pub fn log(msg: impl AsRef<str>) {
    let _g = lock(&LOG_LOCK);
    let file = paths::get().log();
    if std::fs::metadata(&file).is_ok_and(|m| m.len() > 1_000_000) {
        let _ = std::fs::rename(&file, file.with_extension("log.old"));
    }
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&file) {
        let _ = writeln!(f, "[{}] {}", chrono::Local::now().format("%Y-%m-%dT%H:%M:%S"), msg.as_ref());
    }
}

// ---------------------------------------------------------------- running things
#[derive(Clone, Debug, Default)]
pub struct Output {
    pub code: i32,
    pub out: String,
    pub err: String,
}

pub const TIMED_OUT: i32 = 124;

/// Full path of a Windows tool. A bare name would make Windows look in PC Shield's own folder first (often
/// Downloads), where any program could drop a fake icacls.exe to run as admin.
pub fn sys_exe(name: &str) -> String {
    if name.contains(['\\', '/']) {
        return name.into();
    }
    let ext = if name.to_lowercase().ends_with(".exe") { "" } else { ".exe" };
    format!("{}\\{name}{ext}", paths::get().system32)
}

/// Run a Windows tool. Never fails outright: a hang or missing tool comes back as an exit code and a message.
pub fn run(tool: &str, args: &[&str], timeout: Duration) -> Output {
    win::run(&sys_exe(tool), args, timeout)
}

/// First thing every script does: only load modules from Windows and Program Files. By default PowerShell also
/// looks in the user's Documents folder - first - so any program could plant a fake "Defender" module there and
/// have it run as admin.
fn prelude() -> String {
    let p = paths::get();
    let mods = format!(
        "{}\\WindowsPowerShell\\v1.0\\Modules;{}\\WindowsPowerShell\\Modules",
        p.system32, p.program_files
    );
    format!(
        "$env:PSModulePath={}; $ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8; ",
        ps_quote(&mods)
    )
}

pub fn ps_timeout(script: &str, timeout: Duration) -> Output {
    let full = prelude() + script;
    win::run(
        &paths::get().powershell(),
        &["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", &full],
        timeout,
    )
}

pub fn ps(script: &str) -> Output {
    ps_timeout(script, Duration::from_secs(600))
}

/// For scripts that end in `'ok'`.
pub fn ps_ok(script: &str) -> Result<(), String> {
    let r = ps(script);
    if r.out.trim().ends_with("ok") {
        Ok(())
    } else {
        Err(r.err.trim().to_string())
    }
}

/// PowerShell string literal. PowerShell also ends a '...' string at curly single quotes, so those are doubled too.
pub fn ps_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for c in s.chars() {
        if matches!(c, '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}') {
            out.push(c);
        }
        out.push(c);
    }
    out.push('\'');
    out
}

// ---------------------------------------------------------------- files
/// Write to a temp file, then rename: a crash or power cut leaves the old file, never half a new one.
pub fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension(format!("{}.tmp", random_hex(4)));
    let r = (|| {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)
    })();
    if r.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    r
}

/// Every file under `top`, never following links or junctions. Return false from `f` to stop early.
pub fn walk_files(top: &Path, f: &mut dyn FnMut(&Path, u64) -> bool) {
    let mut stack = vec![top.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else { continue };
        for e in entries.flatten() {
            let p = e.path();
            let Ok(md) = e.metadata() else { continue };
            if win::is_link(&p) {
                continue;
            }
            if md.is_dir() {
                stack.push(p);
            } else if !f(&p, md.len()) {
                return;
            }
        }
    }
}

pub fn random_bytes(buf: &mut [u8]) {
    getrandom::fill(buf).expect("Windows' random number generator failed");
}

pub fn random_hex(bytes: usize) -> String {
    let mut b = vec![0u8; bytes];
    random_bytes(&mut b);
    base16ct::lower::encode_string(&b)
}

// ---------------------------------------------------------------- Windows-style paths (as text)
pub fn base_name(p: &str) -> &str {
    p.rsplit(['\\', '/']).next().unwrap_or(p)
}

pub fn dir_name(p: &str) -> &str {
    p.rfind(['\\', '/']).map_or("", |i| &p[..i])
}

pub fn is_abs(p: &str) -> bool {
    let b = p.as_bytes();
    p.starts_with("\\\\") || p.starts_with('/') || (b.len() > 2 && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/'))
}

/// Same path, ignoring case and slash direction.
pub fn same_path(a: &str, b: &str) -> bool {
    norm(a) == norm(b)
}

pub fn norm(p: &str) -> String {
    let p = match (p.strip_prefix(r"\\?\UNC\"), p.strip_prefix(r"\\?\")) {
        (Some(share), _) => format!(r"\\{share}"),
        (_, Some(p)) => p.to_string(),
        _ => p.to_string(),
    };
    p.replace('/', "\\").trim_end_matches('\\').to_lowercase()
}

pub fn text(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

/// "%ProgramFiles%\x" -> "C:\Program Files\x". Unknown names stay as they are.
pub fn expand_env(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find('%') {
        out.push_str(&rest[..i]);
        let after = &rest[i + 1..];
        match after.find('%').and_then(|j| win::env(&after[..j]).map(|v| (j, v))) {
            Some((j, v)) => {
                out.push_str(&v);
                rest = &after[j + 1..];
            }
            None => {
                out.push('%');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

// ---------------------------------------------------------------- values
pub fn human(n: u64) -> String {
    let mut n = n as f64;
    for unit in ["B", "KB", "MB", "GB", "TB"] {
        if n < 1024.0 {
            return format!("{n:.1} {unit}");
        }
        n /= 1024.0;
    }
    format!("{n:.1} PB")
}

pub fn now_iso() -> String {
    chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, false)
}

pub fn now_minutes() -> String {
    chrono::Local::now().format("%Y-%m-%d %H:%M").to_string()
}

pub fn epoch() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0.0, |d| d.as_secs_f64())
}

/// JSON number or numeric text (WMI hands 64-bit numbers over as text).
pub fn num(v: &Value) -> i64 {
    match v {
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)).unwrap_or(0),
        Value::String(s) => s.trim().parse().unwrap_or(0),
        Value::Bool(b) => *b as i64,
        _ => 0,
    }
}

pub fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

/// A list, or a single value where a list was expected.
pub fn strings(v: &Value) -> Vec<String> {
    match v {
        Value::Array(a) => a.iter().filter_map(|x| x.as_str().map(String::from)).collect(),
        Value::String(x) => vec![x.clone()],
        _ => vec![],
    }
}

pub fn ok() -> Value {
    serde_json::json!({"ok": true})
}

pub fn fail(msg: impl Into<String>) -> Value {
    serde_json::json!({"ok": false, "message": msg.into()})
}

pub fn done(msg: impl Into<String>) -> Value {
    serde_json::json!({"ok": true, "message": msg.into()})
}

/// "20261118101500.000000+000" (WMI) -> local time.
pub fn cim_time(v: &Value) -> Option<chrono::DateTime<chrono::Local>> {
    let t = v.as_str()?;
    let base = chrono::NaiveDateTime::parse_from_str(t.get(..14)?, "%Y%m%d%H%M%S").ok()?;
    let mins: i64 = t.get(21..25).and_then(|x| x.parse().ok()).unwrap_or(0);
    Some((base.and_utc() - chrono::Duration::minutes(mins)).with_timezone(&chrono::Local))
}

/// Error text for people.
pub fn explain(e: &anyhow::Error) -> String {
    match e.downcast_ref::<std::io::Error>() {
        Some(io) if io.kind() == std::io::ErrorKind::PermissionDenied =>
            "Windows blocked that change - run PC Shield as administrator.".into(),
        _ => format!("{e:#}"),
    }
}
