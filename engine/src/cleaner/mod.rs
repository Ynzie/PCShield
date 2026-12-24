//! PC Cleaner: what takes up space on a drive, what it is, and cleaning or moving it without breaking anything.
//! `rules` decides what may happen to something, `junk` deletes known junk, `mover` moves things and brings them back.
pub mod junk;
pub mod mover;
pub mod rules;

use crate::util::*;
use crate::win::{self, DriveKind};
use crate::{shredder, system};
use anyhow::{bail, Result};
use rules::{judge, measure, Facts, Measure, Verdict};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::Mutex;

/// Smaller things aren't worth a row.
const BIG: u64 = 100 << 20;
/// Keep this much free on a drive we move to.
const SPARE: u64 = 1 << 30;

#[derive(Clone, Debug, Serialize)]
pub struct Item {
    pub path: String,
    pub dir: bool,
    pub size: u64,
    pub files: usize,
    /// Seconds since 1970.
    pub newest: u64,
    pub biggest: Vec<(u64, String)>,
    /// Who signed the programs inside, for things we don't know.
    pub maker: String,
    #[serde(flatten)]
    pub verdict: Verdict,
}

#[derive(Clone, Default, Serialize)]
pub struct State {
    pub running: bool,
    /// check, clean, recycle, move, undo, recover
    pub kind: &'static str,
    pub drive: String,
    pub current: String,
    pub done: u64,
    pub total: u64,
    pub message: String,
    pub problems: Vec<String>,
    /// When the drive was checked; the lists below are from then.
    pub checked: Option<String>,
    pub junk: Vec<junk::Junk>,
    pub items: Vec<Item>,
    /// Bytes in things too small for the list.
    pub small: u64,
    pub unread: usize,
}

static STATE: Mutex<Option<State>> = Mutex::new(None);
static STOP: AtomicBool = AtomicBool::new(false);

fn with<R>(f: impl FnOnce(&mut State) -> R) -> R {
    f(lock(&STATE).get_or_insert_with(State::default))
}
pub fn state() -> State {
    with(|s| s.clone())
}
pub(crate) fn say(what: &str) {
    with(|s| s.current = what.into());
}
pub(crate) fn tick(bytes: u64) {
    with(|s| s.done += bytes);
}
pub(crate) fn stopped() -> bool {
    STOP.load(SeqCst)
}
pub fn cancel() -> Value {
    STOP.store(true, SeqCst);
    ok()
}

/// One thing at a time.
fn begin(kind: &'static str) -> bool {
    with(|s| {
        if s.running {
            return false;
        }
        STOP.store(false, SeqCst);
        *s = State { running: true, kind, message: String::new(), problems: vec![], current: String::new(), done: 0, total: 0, ..std::mem::take(s) };
        true
    })
}

fn start(kind: &'static str, work: impl FnOnce() -> String + Send + 'static) -> Value {
    if !begin(kind) {
        return fail("PC Cleaner is still busy.");
    }
    std::thread::spawn(move || {
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work));
        with(|s| {
            s.message = r.unwrap_or_else(|_| "Something unexpected went wrong (details in pcshield.log).".into());
            s.running = false;
            s.current.clear();
        });
    });
    ok()
}

fn problem(p: impl Into<String>) {
    let p = p.into();
    log(format!("cleaner: {p}"));
    with(|s| s.problems.push(p));
}

pub fn drives() -> Value {
    let usb = system::usb_drives();
    win::drives()
        .iter()
        .filter(|d| d.kind != DriveKind::Other)
        .map(|d| json!({"letter": d.letter, "free": d.free, "total": d.total, "usb": usb.contains(&d.letter) || d.kind == DriveKind::Removable}))
        .collect()
}

fn root_of(letter: &str) -> Option<(char, PathBuf)> {
    let l = letter.trim().trim_end_matches([':', '\\']);
    let c = l.chars().next().filter(|c| l.len() == 1 && c.is_ascii_alphabetic())?.to_ascii_uppercase();
    Some((c, PathBuf::from(format!("{c}:\\"))))
}

// ---------------------------------------------------------------- checking a drive
fn item(p: &Path, m: Measure, f: &Facts) -> Item {
    let verdict = judge(p, &m, f);
    Item { path: text(p), dir: p.is_dir(), size: m.size, files: m.files, newest: m.newest, biggest: m.biggest, maker: String::new(), verdict }
}

/// The things to list: whole folders where that makes sense, what's inside where it doesn't.
fn parts(dir: &Path, f: &Facts, skip: &HashSet<PathBuf>, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let p = e.path();
        if win::is_link(&p) || skip.contains(&p) {
            continue;
        }
        if p.is_dir() && f.look_inside(&p) {
            parts(&p, f, skip, out);
        } else {
            out.push(p);
        }
    }
}

pub fn check(letter: &str) -> Value {
    let Some((c, root)) = root_of(letter).filter(|(c, _)| win::drives().iter().any(|d| d.letter == *c && d.kind != DriveKind::Other)) else {
        return fail("Pick a drive.");
    };
    let used = win::drives().iter().find(|d| d.letter == c).map_or(0, |d| d.used);
    start("check", move || check_root(&root, &c.to_string(), used))
}

/// Looks only. Public so tests can check a folder instead of a drive.
pub fn check_root(root: &Path, name: &str, used: u64) -> String {
    with(|s| {
        (s.checked, s.junk, s.items, s.small, s.unread) = (None, vec![], vec![], 0, 0);
        (s.drive, s.total) = (name.into(), used);
    });
    let f = Facts::new();
    say("Known junk");
    let junk: Vec<_> = junk::KINDS.iter().map(|k| junk::find(k, root)).filter(|j| j.size >= 1 << 20).collect();
    let mut todo = vec![];
    parts(root, &f, &junk::all_folders().into_iter().collect(), &mut todo);
    let (mut items, mut small, mut unread) = (vec![], 0, 0);
    for p in todo {
        if stopped() {
            return "Stopped.".into();
        }
        say(&text(&p));
        let mut waiting = 0; // not one lock per file
        let m = measure(&p, &mut |n| {
            waiting += n;
            if waiting > 50 << 20 {
                tick(std::mem::take(&mut waiting));
            }
            !stopped()
        });
        tick(waiting);
        unread += m.unread;
        if m.size < BIG {
            small += m.size;
            continue;
        }
        let programs: Vec<String> = m.programs.iter().map(|x| x.1.clone()).collect();
        let mut i = item(&p, m, &f);
        if i.verdict.group == "unsure" && !programs.is_empty() {
            let signed = win::signatures(&programs);
            let maker = programs.iter().filter_map(|p| signed.get(&p.to_lowercase())).find(|s| s.0 == "Valid" && !s.1.is_empty());
            i.maker = maker.map(|s| s.1.clone()).unwrap_or_default();
        }
        items.push(i);
    }
    if stopped() {
        return "Stopped.".into();
    }
    items.sort_by_key(|i| std::cmp::Reverse(i.size));
    with(|s| {
        (s.junk, s.items, s.small, s.unread) = (junk, items, small, unread);
        s.checked = Some(now_minutes());
    });
    String::new()
}

// ---------------------------------------------------------------- doing something about it
pub fn clean_junk(ids: Vec<String>) -> Value {
    let kinds: Vec<_> = junk::KINDS.iter().filter(|k| ids.iter().any(|i| i == k.id)).collect();
    if kinds.is_empty() {
        return fail("Nothing to clean.");
    }
    start("clean", move || {
        let (mut freed, mut kept) = (0, 0);
        for k in kinds {
            match junk::clean(k) {
                Ok((f, n)) => {
                    (freed, kept) = (freed + f, kept + n);
                    with(|s| {
                        for j in s.junk.iter_mut().filter(|j| j.id == k.id) {
                            j.size = j.size.saturating_sub(f);
                        }
                        s.junk.retain(|j| j.id != k.id || j.size >= 1 << 20);
                    });
                }
                Err(e) => problem(e),
            }
        }
        let rest = if kept > 0 { format!(" {kept} still in use were skipped.") } else { String::new() };
        format!("Cleaned {}.{rest}", human(freed))
    })
}

/// Look at it again now: the page's list may be old, and isn't trusted anyway.
fn fresh(path: &str, f: &Facts) -> Result<(PathBuf, Item)> {
    if !is_abs(path) {
        bail!("Not a full path.");
    }
    let p = PathBuf::from(path);
    if p.symlink_metadata().is_err() {
        bail!("It isn't there any more.");
    }
    if f.look_inside(&p) {
        bail!("There are important folders in it.");
    }
    let m = measure(&p, &mut |_| !stopped());
    if stopped() {
        bail!("Stopped.");
    }
    let i = item(&p, m, f);
    Ok((p, i))
}

fn drop_from_list(path: &str) {
    with(|s| s.items.retain(|i| i.path != path));
}

fn each(paths: Vec<String>, done: &str, mut f: impl FnMut(&str) -> Result<u64>) -> String {
    let (mut size, mut n) = (0, 0);
    for p in &paths {
        if stopped() {
            break;
        }
        say(p);
        match f(p) {
            Ok(s) => {
                (size, n) = (size + s, n + 1);
                drop_from_list(p);
            }
            Err(e) => problem(format!("{p}: {e:#}")),
        }
    }
    if n == 0 { "Nothing was changed.".into() } else { format!("{done} {n} of {} ({}).", paths.len(), human(size)) }
}

pub fn recycle(paths: Vec<String>) -> Value {
    if paths.is_empty() {
        return fail("Nothing picked.");
    }
    start("recycle", move || {
        let f = Facts::new();
        let r = each(paths, "In the Recycle Bin:", |path| {
            let (p, i) = fresh(path, &f)?;
            if !i.verdict.recycle {
                bail!("PC Shield doesn't delete this. {}", i.verdict.about);
            }
            if let Some(name) = mover::running_in(&p) {
                bail!("{name} is running. Close it and try again.");
            }
            let root = shredder::letter_of(path).map_or("/".into(), |l| format!("{l}:\\"));
            match win::recycle_bin(&root) {
                None => bail!("This drive has no Recycle Bin, so it would be gone for good. Delete it in Explorer if you're sure."),
                Some(b) if i.size > b.limit => bail!("It's too big for the Recycle Bin, so it would be gone for good. Delete it in \
                    Explorer if you're sure."),
                Some(b) if b.used + i.size > b.limit => bail!("The Recycle Bin is too full: older things in it would be gone for good. \
                    Empty it first."),
                _ => {}
            }
            win::recycle(&p)?;
            Ok(i.size)
        });
        if r.starts_with("In the") { format!("{r} The space comes back once you empty the bin.") } else { r }
    })
}

/// The top of the drive to move to, if it's a good place for this.
fn target(letter: &str, path: &str, i: &Item) -> Result<PathBuf> {
    let Some((c, root)) = root_of(letter) else { bail!("Pick a drive to move to.") };
    let Some(d) = win::drives().into_iter().find(|d| d.letter == c && d.kind != DriveKind::Other) else {
        bail!("Drive {c}: isn't there.");
    };
    if shredder::letter_of(path) == Some(c) {
        bail!("It's already on {c}:.");
    }
    if win::file_system(&text(&root)).as_deref() != Some("NTFS") {
        bail!("{c}: isn't formatted as NTFS, so permissions would be lost.");
    }
    let unplugs = d.kind == DriveKind::Removable || system::usb_drives().contains(&c);
    if unplugs && !i.verdict.usb_ok {
        bail!("{c}: can be unplugged, and then this would stop working. Pick a drive inside the PC.");
    }
    room(&d, i.size)?;
    Ok(root)
}

fn room(d: &win::Drive, size: u64) -> Result<()> {
    if d.free < size.saturating_add(size / 50).saturating_add(SPARE) {
        bail!("Not enough room on {}: ({} free, needs {}).", d.letter, human(d.free), human(size + size / 50 + SPARE));
    }
    Ok(())
}

pub fn move_items(paths: Vec<String>, letter: &str) -> Value {
    if paths.is_empty() {
        return fail("Nothing picked.");
    }
    let letter = letter.to_string();
    start("move", move || {
        let f = Facts::new();
        each(paths, "Moved", |path| {
            let (p, i) = fresh(path, &f)?;
            if !i.verdict.movable {
                bail!("PC Shield doesn't move this. {}", if i.verdict.no_move.is_empty() { &i.verdict.about } else { &i.verdict.no_move });
            }
            let root = target(&letter, path, &i)?;
            with(|s| (s.done, s.total) = (0, i.size * mover::PASSES));
            if let Some(note) = mover::move_out(&p, &root, i.size)? {
                problem(note);
            }
            Ok(i.size)
        })
    })
}

pub fn moved() -> Result<Value> {
    Ok(json!(mover::load()?.iter().rev().map(|m| {
        json!({"id": m.id, "from": text(&m.from), "to": text(&m.to), "size": m.size, "when": m.when,
            "finished": m.step == mover::Step::Moved, "there": m.to.symlink_metadata().is_ok()})
    }).collect::<Vec<_>>()))
}

pub fn undo(id: &str) -> Value {
    let id = id.to_string();
    start("undo", move || {
        let r = (|| -> Result<String> {
            let Some(m) = mover::load()?.into_iter().find(|m| m.id == id) else { bail!("It's not in the list any more.") };
            say(&text(&m.to));
            if mover::can_come_back(&m)? {
                let size = measure(&m.to, &mut |_| !stopped()).size;
                with(|s| s.total = size * mover::PASSES);
                let home = shredder::letter_of(&text(&m.from));
                if let Some(d) = win::drives().into_iter().find(|d| Some(d.letter) == home) {
                    room(&d, size)?;
                }
            }
            Ok(mover::move_back(&m)?.unwrap_or_else(|| format!("Back where it was: {}", m.from.display())))
        })();
        r.unwrap_or_else(|e| {
            problem(format!("{e:#}"));
            "Nothing was changed.".into()
        })
    })
}

/// At start: finish or undo a move that was cut off. Call it before anything else can start one.
pub fn recover() {
    match mover::load() {
        Ok(l) if l.iter().any(|m| m.step != mover::Step::Moved) => {
            start("recover", || {
                if let Err(e) = mover::recover_all() {
                    problem(format!("{e:#}"));
                }
                String::new()
            });
        }
        Ok(_) => {}
        Err(e) => log(format!("cleaner: {e:#}")),
    }
}
