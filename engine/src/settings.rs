//! settings.json: one flat JSON object, same format the Python version used.
use crate::paths;
use crate::util::{lock, log, write_atomic};
use serde_json::{Map, Value};
use std::fs::{File, OpenOptions};
use std::sync::Mutex;
use std::time::{Duration, Instant};

static LOCK: Mutex<()> = Mutex::new(());

pub fn load() -> Map<String, Value> {
    read().unwrap_or_default()
}

fn parse(b: &[u8]) -> Option<Map<String, Value>> {
    serde_json::from_slice(b.strip_prefix(b"\xef\xbb\xbf").unwrap_or(b)).ok() // Notepad may add a byte-order mark
}

/// `Err` = it's there but can't be read right now, which must not be taken for "no settings".
fn read() -> std::io::Result<Map<String, Value>> {
    let file = paths::get().settings();
    let mut tries = 0;
    loop {
        match std::fs::read(&file) {
            Ok(b) => return Ok(parse(&b).unwrap_or_default()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Map::new()),
            Err(e) if tries == 10 => return Err(e),
            Err(_) => std::thread::sleep(Duration::from_millis(50)), // e.g. antivirus or a backup looking at it
        }
        tries += 1;
    }
}

pub fn get(key: &str) -> Value {
    load().remove(key).unwrap_or(Value::Null)
}

pub fn get_str(key: &str) -> Option<String> {
    get(key).as_str().map(String::from)
}

pub fn get_bool(key: &str, default: bool) -> bool {
    get(key).as_bool().unwrap_or(default)
}

pub fn save(key: &str, value: Value) -> std::io::Result<()> {
    let mut m = Map::new();
    m.insert(key.into(), value);
    save_many(m)
}

/// Read, change, write - under a lock the scheduled-scan process also takes, so neither loses the other's change.
pub fn save_many(changes: Map<String, Value>) -> std::io::Result<()> {
    let _in_process = lock(&LOCK);
    let _between = file_lock("settings.lock", Duration::from_secs(3));
    let mut s = read()?;
    let file = paths::get().settings();
    if s.is_empty() && std::fs::read(&file).is_ok_and(|b| !b.is_empty() && parse(&b).is_none()) {
        log("settings.json was damaged; kept as settings.damaged.json");
        let _ = std::fs::copy(&file, file.with_file_name("settings.damaged.json"));
    }
    s.extend(changes);
    write_atomic(&file, &serde_json::to_vec_pretty(&s)?)
}

/// Lock shared with other PC Shield processes. `wait` has an end: anyone who can read the folder could hold it forever.
pub(crate) fn file_lock(name: &str, wait: Duration) -> Option<File> {
    let f = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(paths::get().data.join(name))
        .ok()?;
    let end = Instant::now() + wait;
    while f.try_lock().is_err() {
        if Instant::now() > end {
            return None;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Some(f)
}
