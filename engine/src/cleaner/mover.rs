//! Moving something to another drive and back. The original goes only after the copy has been compared byte for byte
//! and works through the link. Each step is written down first, so a crash or power cut can be put right at the next start.
use super::{stopped, tick};
use crate::util::*;
use crate::{install, paths, win};
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

pub const SHELF: &str = "PC Shield Moved";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Step {
    /// The original is still in charge.
    Out,
    /// The copy is in charge; the renamed original is being deleted.
    OutCleaning,
    Moved,
    /// Coming back; the copy is still in charge.
    Back,
    /// Back in its old place; the moved copy is being deleted.
    BackCleaning,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Move {
    pub id: String,
    pub from: PathBuf,
    pub to: PathBuf,
    pub dir: bool,
    pub size: u64,
    pub when: String,
    pub step: Step,
}

// ---------------------------------------------------------------- the list
fn list_file() -> PathBuf {
    paths::get().data.join("moves.json")
}

pub fn load() -> Result<Vec<Move>> {
    match fs::read(list_file()) {
        Ok(b) => serde_json::from_slice(&b).context("The list of moved things is damaged (moves.json)"),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(vec![]),
        Err(e) => Err(e).context("Couldn't read the list of moved things"),
    }
}

fn store(all: &[Move]) -> Result<()> {
    write_atomic(&list_file(), &serde_json::to_vec_pretty(all)?).context("Couldn't write down the move")
}

fn put(m: &Move) -> Result<()> {
    let mut all = load()?;
    all.retain(|x| x.id != m.id);
    all.push(m.clone());
    store(&all)
}

fn forget(m: &Move) -> Result<()> {
    let mut all = load()?;
    all.retain(|x| x.id != m.id);
    store(&all)
}

// ---------------------------------------------------------------- small pieces
fn beside(p: &Path, end: &str) -> PathBuf {
    let mut n = p.file_name().unwrap_or_default().to_os_string();
    n.push(end);
    p.with_file_name(n)
}
/// The renamed original, for a moment.
fn old_name(p: &Path) -> PathBuf {
    beside(p, ".pcshield-old")
}
fn new_name(p: &Path) -> PathBuf {
    beside(p, ".pcshield-new")
}

/// Something has this name, even if it's a link to nowhere.
fn there(p: &Path) -> bool {
    p.symlink_metadata().is_ok()
}
fn real_thing(p: &Path) -> bool {
    there(p) && !win::is_link(p)
}

/// Never follows links.
fn remove(p: &Path) -> io::Result<()> {
    if !there(p) {
        Ok(())
    } else if win::is_link(p) {
        fs::remove_file(p).or_else(|_| fs::remove_dir(p))
    } else if p.is_dir() {
        fs::remove_dir_all(p)
    } else {
        fs::remove_file(p)
    }
}

/// Antivirus and search look at new files for a moment.
fn rename(a: &Path, b: &Path) -> io::Result<()> {
    if there(b) {
        return Err(io::Error::new(io::ErrorKind::AlreadyExists, format!("{} is already there", b.display())));
    }
    let mut tries = 0;
    loop {
        match win::rename(a, b) {
            Err(_) if tries < 10 => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(100));
            }
            r => return r,
        }
    }
}

fn check_stop() -> Result<()> {
    if stopped() { bail!("Stopped. Everything is where it was.") } else { Ok(()) }
}

#[derive(Debug, PartialEq, Eq)]
struct Entry {
    rel: PathBuf,
    dir: bool,
    len: u64,
    changed: Option<SystemTime>,
}

/// Everything in it, folders before what's inside them. Fails on anything that can't be copied exactly.
fn contents(top: &Path) -> Result<Vec<Entry>> {
    let mut out = vec![];
    let mut stack = vec![PathBuf::new()];
    while let Some(rel) = stack.pop() {
        let full = if rel.as_os_str().is_empty() { top.to_path_buf() } else { top.join(&rel) };
        let m = full.symlink_metadata().with_context(|| format!("Couldn't open {}", full.display()))?;
        if win::is_link(&full) {
            bail!("{} is a link to another place.", full.display());
        }
        let s = win::stored(&m);
        if s.online || s.encrypted {
            bail!("{} is {}.", full.display(), if s.online { "only online" } else { "encrypted" });
        }
        if m.is_dir() {
            for e in fs::read_dir(&full).with_context(|| format!("Couldn't open {}", full.display()))? {
                stack.push(rel.join(e?.file_name()));
            }
        } else if win::hard_links(&full)? > 1 {
            bail!("{} shares its contents with a file somewhere else.", full.display());
        }
        out.push(Entry { dir: m.is_dir(), len: if m.is_dir() { 0 } else { m.len() }, changed: if m.is_dir() { None } else { m.modified().ok() }, rel });
    }
    out.sort_by(|a, b| a.rel.cmp(&b.rel));
    Ok(out)
}

fn hash(p: &Path) -> Result<[u8; 32]> {
    let mut f = File::open(p)?;
    let mut h = Sha256::new();
    let mut buf = vec![0; 1 << 20];
    loop {
        match f.read(&mut buf)? {
            0 => return Ok(h.finalize().into()),
            n => {
                h.update(&buf[..n]);
                tick(n as u64);
                check_stop()?;
            }
        }
    }
}

fn copy_all(from: &Path, to: &Path, list: &[Entry]) -> Result<()> {
    for e in list {
        check_stop()?;
        let top = e.rel.as_os_str().is_empty();
        let (a, b) = if top { (from.to_path_buf(), to.to_path_buf()) } else { (from.join(&e.rel), to.join(&e.rel)) };
        super::say(&text(&a));
        let failed = || format!("Couldn't copy {}", a.display());
        if e.dir {
            fs::create_dir(&b).with_context(failed)?;
            win::copy_security(&a, &b, top).with_context(failed)?;
            continue;
        }
        let mut before = 0;
        let r = win::copy_file(&a, &b, &mut |done| {
            tick(done.saturating_sub(before));
            before = before.max(done);
            !stopped()
        });
        check_stop()?;
        r.with_context(failed)?;
        win::copy_security(&a, &b, top).with_context(failed)?;
        if hash(&a)? != hash(&b)? {
            bail!("The copy of {} isn't the same as the original. That can mean a drive or memory problem.", a.display());
        }
    }
    win::flush_drive(to).context("Couldn't finish writing to the drive")
}

/// Bytes [`tick`] hears about for something this big: one copy, two reads.
pub const PASSES: u64 = 3;

fn in_use() -> anyhow::Error {
    anyhow!("A program is using it. Close that program (look in the tray too) and try again.")
}

/// Who has a program running from here?
pub fn running_in(p: &Path) -> Option<String> {
    let n = norm(&text(p));
    let dir = format!("{n}\\");
    win::processes().into_iter().find_map(|x| {
        let e = norm(x.exe.as_deref()?);
        (e == n || e.starts_with(&dir)).then_some(x.name)
    })
}

fn not_running(places: &[&Path]) -> Result<()> {
    match places.iter().find_map(|p| running_in(p)) {
        Some(name) => bail!("{name} is running. Close it (look in the tray too) and try again."),
        None => Ok(()),
    }
}

/// Free name on the shelf: "Game", "Game (2)", ...
fn place_for(shelf: &Path, from: &Path) -> Result<PathBuf> {
    let name = from.file_name().context("no name")?;
    let (stem, end) = (Path::new(name).file_stem().unwrap_or(name).to_string_lossy(), Path::new(name).extension());
    (1..1000)
        .map(|i| match (i, end) {
            (1, _) => shelf.join(name),
            (_, Some(e)) => shelf.join(format!("{stem} ({i}).{}", e.to_string_lossy())),
            _ => shelf.join(format!("{stem} ({i})")),
        })
        .find(|p| !there(p) && !there(&old_name(p)))
        .context("no free name")
}

// ---------------------------------------------------------------- out
/// Move `from` to `root` (the top of another drive) and leave a link. Returns a note when something is left to do.
pub fn move_out(from: &Path, root: &Path, size: u64) -> Result<Option<String>> {
    let parent = from.parent().context("no folder")?;
    not_running(&[from])?;
    let _hold = win::hold_dir(parent)?;
    let old = old_name(from);
    if there(&old) {
        bail!("{} is in the way.", old.display());
    }
    let shelf = root.join(SHELF);
    install::admin_dir(&shelf)?;
    let to = place_for(&shelf, from)?;
    let mut m = Move { id: random_hex(8), from: from.into(), to, dir: from.is_dir(), size, when: now_minutes(), step: Step::Out };
    put(&m)?;
    if let Err(e) = out_steps(&mut m, &old) {
        undo_out(&m).context("Putting it back didn't finish. PC Shield tries again when it next starts")?;
        return Err(e);
    }
    Ok(clean_out(&mut m).err().map(|e| {
        log(format!("deleting {}: {e:#}", old.display()));
        format!("Moved, but some of the old copy couldn't be deleted yet: {}. PC Shield tries again when it next starts.", old.display())
    }))
}

fn out_steps(m: &mut Move, old: &Path) -> Result<()> {
    // In use? Better to know before copying for an hour.
    rename(&m.from, old).map_err(|_| in_use())?;
    rename(old, &m.from)?;
    let list = contents(&m.from)?;
    copy_all(&m.from, &m.to, &list)?;
    super::say("Switching over");
    rename(&m.from, old).map_err(|_| in_use())?;
    if contents(old)? != list {
        bail!("Something in it changed during the copy. Close the program that uses it and try again.");
    }
    win::make_link(&m.to, &m.from, m.dir).context("Couldn't put the link in place")?;
    let works = if m.dir { fs::read_dir(&m.from).is_ok_and(|a| fs::read_dir(old).is_ok_and(|b| a.count() == b.count())) }
        else { File::open(&m.from).is_ok() };
    if !works {
        bail!("The link didn't work.");
    }
    let before = m.step;
    m.step = Step::OutCleaning;
    put(m).inspect_err(|_| m.step = before)
}

/// Only while the original is still complete.
fn undo_out(m: &Move) -> Result<()> {
    let old = old_name(&m.from);
    if there(&old) {
        if win::is_link(&m.from) {
            remove(&m.from)?;
        }
        rename(&old, &m.from)?;
    }
    if !real_thing(&m.from) {
        bail!("{} isn't there", m.from.display()); // then the copy may be all there is
    }
    remove(&m.to)?;
    forget(m)
}

fn clean_out(m: &mut Move) -> Result<()> {
    if !real_thing(&m.to) {
        bail!("{} isn't there", m.to.display());
    }
    remove(&old_name(&m.from))?;
    m.step = Step::Moved;
    put(m)
}

// ---------------------------------------------------------------- back
fn leads_to(link: &Path, to: &Path) -> bool {
    fs::read_link(link).is_ok_and(|t| same_path(&text(&t), &text(to)))
}

/// What has to be true before copying starts. `Ok(false)`: it's gone, and there's nothing to bring back.
pub fn can_come_back(m: &Move) -> Result<bool> {
    if m.step != Step::Moved {
        bail!("PC Shield is still finishing this move. Restart PC Shield and try again.");
    }
    if !there(&m.to) {
        let shelf_there = m.to.parent().is_some_and(there);
        if !shelf_there {
            bail!("The drive it's on isn't connected, or {SHELF} was removed from it.");
        }
        return Ok(false);
    }
    if there(&m.from) && !leads_to(&m.from, &m.to) {
        bail!("There's something else at {} now. Rename that first.", m.from.display());
    }
    if !m.from.parent().is_some_and(Path::is_dir) {
        bail!("The folder it came from isn't there any more: {}", m.from.parent().unwrap_or(Path::new("")).display());
    }
    Ok(true)
}

pub fn move_back(m: &Move) -> Result<Option<String>> {
    let mut m = m.clone();
    if !can_come_back(&m)? {
        if win::is_link(&m.from) {
            remove(&m.from)?;
        }
        forget(&m)?;
        return Ok(Some(format!("{} was already gone, so there was nothing to bring back.", m.to.display())));
    }
    not_running(&[&m.from, &m.to])?;
    let parent = m.from.parent().context("no folder")?;
    if crate::shredder::real_path(&text(parent)) != norm(&text(parent)) {
        bail!("{} leads somewhere else now.", parent.display());
    }
    let _hold = win::hold_dir(parent)?;
    let (new, old) = (new_name(&m.from), old_name(&m.to));
    if there(&new) || there(&old) {
        bail!("{} is in the way.", if there(&new) { new.display() } else { old.display() });
    }
    m.step = Step::Back;
    put(&m)?;
    if let Err(e) = back_steps(&mut m, &new, &old) {
        undo_back(&mut m).context("Putting it back didn't finish. PC Shield tries again when it next starts")?;
        return Err(e);
    }
    Ok(clean_back(&m).err().map(|e| {
        log(format!("deleting {}: {e:#}", old.display()));
        format!("It's back, but some of the moved copy couldn't be deleted yet: {}. PC Shield tries again when it next starts.", old.display())
    }))
}

fn back_steps(m: &mut Move, new: &Path, old: &Path) -> Result<()> {
    rename(&m.to, old).map_err(|_| in_use())?;
    rename(old, &m.to)?;
    let list = contents(&m.to)?;
    copy_all(&m.to, new, &list)?;
    super::say("Switching over");
    rename(&m.to, old).map_err(|_| in_use())?;
    if contents(old)? != list {
        bail!("Something in it changed during the copy. Close the program that uses it and try again.");
    }
    remove(&m.from)?; // the link
    rename(new, &m.from)?;
    m.step = Step::BackCleaning;
    put(m).inspect_err(|_| m.step = Step::Back)
}

fn undo_back(m: &mut Move) -> Result<()> {
    let (new, old) = (new_name(&m.from), old_name(&m.to));
    if there(&old) && !there(&new) && real_thing(&m.from) {
        // it was all done but for writing that down
        m.step = Step::BackCleaning;
        put(m)?;
        return clean_back(m);
    }
    if there(&old) {
        rename(&old, &m.to)?;
    }
    if !real_thing(&m.to) {
        bail!("{} isn't there", m.to.display());
    }
    if !there(&m.from) {
        win::make_link(&m.to, &m.from, m.dir)?;
    }
    remove(&new)?;
    m.step = Step::Moved;
    put(m)
}

fn clean_back(m: &Move) -> Result<()> {
    if !real_thing(&m.from) {
        bail!("{} isn't there", m.from.display());
    }
    remove(&old_name(&m.to))?;
    forget(m)
}

// ---------------------------------------------------------------- after a crash
/// Finish or undo whatever was going on. A drive that isn't connected has to wait.
pub fn recover_all() -> Result<()> {
    for mut m in load()? {
        if m.step == Step::Moved || !m.to.parent().is_some_and(there) || !m.from.parent().is_some_and(there) {
            continue;
        }
        let what = m.step;
        let r = match what {
            Step::Out => undo_out(&m),
            Step::OutCleaning => clean_out(&mut m),
            Step::Back => undo_back(&mut m),
            Step::BackCleaning => clean_back(&m),
            Step::Moved => Ok(()),
        };
        log(match r {
            Ok(()) => format!("cleaned up an interrupted move of {} ({what:?})", m.from.display()),
            Err(e) => format!("an interrupted move of {} ({what:?}): {e:#}", m.from.display()),
        });
    }
    Ok(())
}
