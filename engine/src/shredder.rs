//! File shredder: overwrite, rename, delete. Knows about SSDs, and never follows links.
use crate::util::*;
use crate::win::{self, DriveKind};
use crate::{paths, system};
use serde::Serialize;
use serde_json::{json, Value};
use std::fs::OpenOptions;
use std::io::{self, Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

const CHUNK: usize = 1 << 20;

#[derive(Clone, Default, Serialize)]
pub struct State {
    pub running: bool,
    pub done: usize,
    pub total: usize,
    pub current: String,
    pub errors: Vec<String>,
    pub log: Vec<String>,
    pub finished: Option<String>,
}

static STATE: Mutex<Option<State>> = Mutex::new(None);

fn with<R>(f: impl FnOnce(&mut State) -> R) -> R {
    f(lock(&STATE).get_or_insert_with(State::default))
}

pub fn state() -> State {
    with(|s| {
        let mut c = s.clone();
        c.log = c.log.split_off(c.log.len().saturating_sub(50));
        c
    })
}

// ---------------------------------------------------------------- what may be shredded
/// Where a path really leads: short names (PROGRA~1), "..", and junctions above it are resolved. A link itself stays
/// a link, because only the link gets deleted.
pub(crate) fn real_path(path: &str) -> String {
    let p = Path::new(path);
    let real = if win::is_link(p) {
        p.parent().and_then(|d| d.canonicalize().ok()).zip(p.file_name()).map(|(d, n)| d.join(n))
    } else {
        p.canonicalize().ok()
    };
    norm(&real.map_or_else(|| path.to_string(), |r| text(&r)))
}

pub(crate) const IN_SYSTEM: &str = "inside Windows or Program Files";

const MOVED: &str = "PC Cleaner moved it to another drive - move it back first, or only the link would be destroyed";

/// PC Cleaner's links. Deleting one would look like a shredded file while the contents are still on the other drive.
fn moved(p: &Path) -> bool {
    win::is_link(p) && std::fs::read_link(p).is_ok_and(|t| t.components().any(|c| c.as_os_str() == crate::cleaner::mover::SHELF))
}

/// Why this can't be shredded, if it can't.
pub fn blocked(path: &str) -> Option<&'static str> {
    if !is_abs(path) {
        return Some("not a full path");
    }
    if moved(Path::new(path)) {
        return Some(MOVED);
    }
    let p = paths::get();
    let lower = |s: &str| norm(s);
    let is_in = |path: &str, dir: &str| !dir.is_empty() && path.starts_with(&format!("{dir}\\"));
    let system = [&p.windows, &p.program_files, &p.program_files_x86].map(|d| lower(d));
    let users = dir_name(&lower(&p.profile)).to_string();
    let mut special: Vec<String> = system.to_vec();
    special.extend([&p.program_data, &p.public, &p.profile, &p.app_data, &p.local_app_data].map(|d| lower(d)));
    special.extend(p.personal.iter().map(|d| lower(d)));
    special.push(format!("{}\\appdata", lower(&p.profile)));
    special.push(format!("{}\\microsoft", lower(&p.program_data)));
    special.extend(win::env("OneDrive").map(|d| lower(&d)));
    special.retain(|d| !d.is_empty());

    for path in [norm(path), real_path(path)] {
        if path.len() <= 3 {
            return Some("a whole drive");
        }
        if special.contains(&path) || (!users.is_empty() && dir_name(&path) == users) {
            return Some("a system or profile folder");
        }
        if special.iter().any(|b| is_in(b, &path)) {
            return Some("a folder that contains system or profile folders");
        }
        if system.iter().any(|b| is_in(&path, b)) {
            return Some(IN_SYSTEM);
        }
        let top = path.get(3..).unwrap_or("").split('\\').next().unwrap_or("");
        let drive = path.as_bytes()[1] == b':';
        if drive && ["boot", "bootmgr", "efi", "recovery", "system volume information", "pagefile.sys", "swapfile.sys",
            "hiberfil.sys"].contains(&top)
        {
            return Some("needed by Windows");
        }
    }
    None
}

pub(crate) fn letter_of(path: &str) -> Option<char> {
    let b = path.strip_prefix(r"\\?\").unwrap_or(path).as_bytes();
    (b.len() >= 2 && b[1] == b':' && b[0].is_ascii_alphabetic()).then(|| b[0].to_ascii_uppercase() as char)
}

pub fn drives() -> Value {
    let media = system::drive_media();
    win::drives()
        .iter()
        .filter(|d| d.kind != DriveKind::Other)
        .map(|d| json!({"letter": d.letter, "media": media.get(&d.letter).unwrap_or(&"Unknown")}))
        .collect()
}

#[derive(Default)]
struct Found {
    files: Vec<PathBuf>,
    /// Deepest first.
    dirs: Vec<PathBuf>,
    /// Removed as links; what they point to is never touched.
    links: Vec<PathBuf>,
}

fn walk(top: &Path) -> Found {
    let mut f = Found::default();
    let mut stack = vec![top.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            let p = e.path();
            if win::is_link(&p) {
                f.links.push(p);
            } else if p.is_dir() {
                f.dirs.push(p.clone());
                stack.push(p);
            } else {
                f.files.push(p);
            }
        }
    }
    f.dirs.sort_by_key(|d| std::cmp::Reverse(d.components().count()));
    f
}

pub fn inspect(list: &[String]) -> Value {
    let media = system::drive_media();
    list.iter()
        .map(|path| {
            let p = Path::new(path);
            let len = |f: &Path| f.metadata().map_or(0, |m| m.len());
            let why = blocked(path);
            // no point counting everything on C: just to say no
            let (size, count) = match (why, win::is_link(p), p.is_dir()) {
                (Some(_), ..) => (0, 0),
                (_, true, _) => (0, 1),
                (_, _, true) => {
                    let f = walk(p);
                    (f.files.iter().map(|f| len(f)).sum(), f.files.len())
                }
                _ => (len(p), p.is_file() as usize),
            };
            json!({"path": path, "is_dir": p.is_dir(), "size": size, "files": count, "blocked": why,
                "media": letter_of(path).and_then(|l| media.get(&l)).unwrap_or(&"Unknown")})
        })
        .collect()
}

// ---------------------------------------------------------------- shredding
fn remove_link(p: &Path) -> io::Result<()> {
    std::fs::remove_file(p).or_else(|_| std::fs::remove_dir(p)) // junctions are removed like folders
}

pub fn shred_file(path: &Path, passes: u32) -> io::Result<()> {
    if moved(path) {
        return Err(io::Error::other(MOVED));
    }
    if win::is_link(path) {
        return remove_link(path);
    }
    if win::hard_links(path)? > 1 {
        return Err(io::Error::other("has other hard links - skipped so the other copy isn't destroyed"));
    }
    let mut perm = path.metadata()?.permissions();
    if perm.readonly() {
        #[allow(clippy::permissions_set_readonly_false)] // on Windows this only clears the read-only flag
        perm.set_readonly(false);
        std::fs::set_permissions(path, perm)?;
    }
    let mut f = OpenOptions::new().write(true).open(path)?;
    let size = f.metadata()?.len();
    let mut buf = vec![0u8; CHUNK];
    for pass in 0..passes {
        f.rewind()?;
        let zeros = passes > 1 && pass == passes - 1;
        if zeros {
            buf.fill(0);
        }
        let mut left = size;
        while left > 0 {
            let n = left.min(CHUNK as u64) as usize;
            if !zeros {
                random_bytes(&mut buf[..n]);
            }
            f.write_all(&buf[..n])?;
            left -= n as u64;
        }
        f.sync_all()?;
    }
    f.set_len(0)?;
    f.sync_all()?;
    drop(f);
    let mut cur = path.to_path_buf();
    for _ in 0..3 {
        let new = path.with_file_name(random_hex(8));
        std::fs::rename(&cur, &new)?;
        cur = new;
    }
    std::fs::remove_file(cur)
}

fn work(list: &[String], passes: u32, trim: bool) {
    let (mut files, mut dirs) = (vec![], vec![]);
    for p in list.iter().map(PathBuf::from) {
        if win::is_link(&p) || p.is_file() {
            files.push(p);
        } else if p.is_dir() {
            let f = walk(&p);
            files.extend(f.files);
            files.extend(f.links);
            dirs.extend(f.dirs);
            dirs.push(p);
        }
    }
    with(|s| s.total = files.len());
    for f in &files {
        with(|s| s.current = text(f));
        let r = shred_file(f, passes);
        with(|s| {
            s.done += 1;
            match r {
                Ok(()) => s.log.push(text(f)),
                Err(e) => s.errors.push(format!("{}: {e}", text(f))),
            }
        });
    }
    for d in dirs {
        // something inside was skipped: leave the folder and its name alone
        if std::fs::read_dir(&d).is_ok_and(|mut r| r.next().is_none()) {
            let new = d.with_file_name(random_hex(8));
            let gone = std::fs::rename(&d, &new).map_or(d, |_| new);
            let _ = std::fs::remove_dir(gone);
        }
    }
    if trim {
        let media = system::drive_media();
        let mut letters: Vec<char> = list.iter().filter_map(|p| letter_of(p)).filter(|l| media.get(l) == Some(&"SSD")).collect();
        letters.sort();
        letters.dedup();
        for l in letters {
            with(|s| s.current = format!("Sending TRIM to {l}: so the SSD erases freed blocks"));
            ps_timeout(&format!("Optimize-Volume -DriveLetter {l} -ReTrim"), Duration::from_secs(900));
        }
    }
}

pub fn start(list: Vec<String>, passes: u32, trim: bool) -> Value {
    if let Some((p, why)) = list.iter().find_map(|p| Some((p, blocked(p)?))) {
        return fail(format!("Refusing to shred {p} ({why})."));
    }
    if list.is_empty() {
        return fail("Nothing to shred.");
    }
    let busy = with(|s| {
        if s.running {
            return true;
        }
        *s = State { running: true, ..Default::default() };
        false
    });
    if busy {
        return fail("Shredder is already running.");
    }
    std::thread::spawn(move || {
        if std::panic::catch_unwind(|| work(&list, passes.clamp(1, 7), trim)).is_err() {
            with(|s| s.errors.push("Something unexpected went wrong - some files may be left.".into()));
        }
        with(|s| {
            s.running = false;
            s.current.clear();
            s.finished = Some(now_minutes());
        });
    });
    ok()
}

// ---------------------------------------------------------------- free space
#[derive(Clone, Default, Serialize)]
pub struct Wipe {
    running: bool,
    drive: Option<char>,
    started: Option<f64>,
    finished: Option<String>,
    wipe_error: Option<String>, // not "error": the page takes that for a failed call
    elapsed: u64,
}

static WIPE: Mutex<Option<Wipe>> = Mutex::new(None);

pub fn wipe_free_space(letter: &str) -> Value {
    let l = letter.trim().trim_end_matches([':', '\\']);
    let Some(l) = l.chars().next().filter(|c| l.len() == 1 && c.is_ascii_alphabetic()) else { return fail("Pick a drive.") };
    let l = l.to_ascii_uppercase();
    let root = format!("{l}:\\");
    if !win::exists(&root) {
        return fail(format!("Drive {l}: isn't there."));
    }
    let mut w = lock(&WIPE);
    if w.as_ref().is_some_and(|w| w.running) {
        return fail("Already wiping.");
    }
    *w = Some(Wipe { running: true, drive: Some(l), started: Some(epoch()), ..Default::default() });
    std::thread::spawn(move || {
        let r = run("cipher", &[&format!("/w:{l}:\\")], Duration::from_secs(24 * 3600));
        if let Some(w) = lock(&WIPE).as_mut() {
            w.running = false;
            w.finished = Some(now_minutes());
            // cipher says all went well even if the drive was pulled out
            if r.code != 0 || !win::exists(&root) {
                log(format!("wiping {l}: {} {}", r.out.trim(), r.err.trim()));
                w.wipe_error = Some(format!("Couldn't finish wiping {l}: (details in pcshield.log)."));
            }
        }
    });
    ok()
}

pub fn wipe_state() -> Wipe {
    let mut w = lock(&WIPE).clone().unwrap_or_default();
    if w.running {
        w.elapsed = w.started.map_or(0, |t| (epoch() - t).max(0.0) as u64);
    }
    w
}
