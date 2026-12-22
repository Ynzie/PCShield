//! settings.json: one flat JSON object, same format the Python version used.
use crate::paths;
use crate::util::{lock, write_atomic};
use serde_json::{Map, Value};
use std::fs::{File, OpenOptions};
use std::sync::Mutex;
use std::time::{Duration, Instant};

static LOCK: Mutex<()> = Mutex::new(());

pub fn load() -> Map<String, Value> {
    std::fs::read(paths::get().settings())
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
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
    let _between = file_lock();
    let mut s = load();
    s.extend(changes);
    write_atomic(&paths::get().settings(), &serde_json::to_vec_pretty(&s)?)
}

/// Waits at most 3 s: anyone who can read the folder could hold the lock forever.
fn file_lock() -> Option<File> {
    let f = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(paths::get().data.join("settings.lock"))
        .ok()?;
    let end = Instant::now() + Duration::from_secs(3);
    while f.try_lock().is_err() {
        if Instant::now() > end {
            return None;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Some(f)
}
