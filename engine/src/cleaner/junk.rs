//! Files that are made again when needed, or that nobody needs. The only things the cleaner deletes for good.
use super::{say, stopped};
use crate::shredder::real_path;
use crate::util::*;
use crate::{paths, win};
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub struct Kind {
    pub id: &'static str,
    pub title: &'static str,
    pub about: &'static str,
    /// In these folders under (Windows, AppData\Local, AppData\Roaming, ProgramData). "*" = every folder there.
    dirs: &'static [(Base, &'static str)],
    /// Leave anything newer than this.
    hours: u64,
    /// Skip while one of these runs.
    programs: &'static [&'static str],
}

#[derive(Clone, Copy)]
enum Base {
    Windows,
    Local,
    Roaming,
    ProgramData,
}
use Base::*;

pub const KINDS: &[Kind] = &[
    Kind { id: "temp", title: "Temporary files", hours: 24, programs: &[],
        about: "Left behind by programs and installers. Only what's over a day old and not in use.",
        dirs: &[(Local, "Temp"), (Windows, "Temp")] },
    Kind { id: "dumps", title: "Crash dumps", hours: 24, programs: &[],
        about: "Made when a program or Windows crashes. Only useful to someone investigating the crash.",
        dirs: &[(Local, "CrashDumps"), (Windows, "Minidump"), (Windows, "LiveKernelReports")] },
    Kind { id: "reports", title: "Error reports", hours: 24, programs: &[],
        about: "Problem reports Windows has sent or tried to send to Microsoft.",
        dirs: &[(Local, "Microsoft/Windows/WER/ReportArchive"), (Local, "Microsoft/Windows/WER/ReportQueue"),
            (ProgramData, "Microsoft/Windows/WER/ReportArchive"), (ProgramData, "Microsoft/Windows/WER/ReportQueue")] },
    Kind { id: "shaders", title: "Graphics cache", hours: 24, programs: &[],
        about: "Made again as you play. Games may stutter a little the first time.",
        dirs: &[(Local, "D3DSCache"), (Local, "NVIDIA/DXCache"), (Local, "NVIDIA/GLCache"), (Local, "AMD/DxCache"), (Local, "AMD/DxcCache")] },
    Kind { id: "chrome", title: "Chrome's cache", hours: 0, programs: &["chrome.exe"],
        about: "Copies of websites. You stay signed in, and bookmarks, passwords and history stay.",
        dirs: &[(Local, "Google/Chrome/User Data/*/Cache"), (Local, "Google/Chrome/User Data/*/Code Cache")] },
    Kind { id: "edge", title: "Edge's cache", hours: 0, programs: &["msedge.exe"],
        about: "Copies of websites. You stay signed in, and bookmarks, passwords and history stay.",
        dirs: &[(Local, "Microsoft/Edge/User Data/*/Cache"), (Local, "Microsoft/Edge/User Data/*/Code Cache")] },
    Kind { id: "brave", title: "Brave's cache", hours: 0, programs: &["brave.exe"],
        about: "Copies of websites. You stay signed in, and bookmarks, passwords and history stay.",
        dirs: &[(Local, "BraveSoftware/Brave-Browser/User Data/*/Cache"), (Local, "BraveSoftware/Brave-Browser/User Data/*/Code Cache")] },
    Kind { id: "firefox", title: "Firefox's cache", hours: 0, programs: &["firefox.exe"],
        about: "Copies of websites. You stay signed in, and bookmarks, passwords and history stay.",
        dirs: &[(Local, "Mozilla/Firefox/Profiles/*/cache2")] },
    Kind { id: "discord", title: "Discord's cache", hours: 0, programs: &["discord.exe"],
        about: "Copies of pictures and videos from chats. You stay signed in.",
        dirs: &[(Roaming, "discord/Cache"), (Roaming, "discord/Code Cache")] },
];

#[derive(Clone, Debug, Default, Serialize)]
pub struct Junk {
    pub id: &'static str,
    pub title: &'static str,
    pub about: &'static str,
    pub size: u64,
}

/// The real folders, not ones that lead somewhere else.
fn folders(k: &Kind) -> Vec<PathBuf> {
    let p = paths::get();
    let mut out = vec![];
    for (base, sub) in k.dirs {
        let base = match base {
            Windows => &p.windows,
            Local => &p.local_app_data,
            Roaming => &p.app_data,
            ProgramData => &p.program_data,
        };
        if base.is_empty() {
            continue;
        }
        let mut now = vec![PathBuf::from(base)];
        for part in sub.split('/') {
            now = match part {
                "*" => now.iter().flat_map(|d| fs::read_dir(d).into_iter().flatten().flatten()).map(|e| e.path()).collect(),
                part => now.iter().map(|d| d.join(part)).collect(),
            };
        }
        out.extend(now);
    }
    out.retain(|d| d.is_dir() && real_path(&text(d)) == norm(&text(d)));
    out
}

/// The junk folders on this drive, so the big list doesn't show them again.
pub fn all_folders() -> Vec<PathBuf> {
    KINDS.iter().flat_map(folders).collect()
}

/// (size, last time anything in it was made or changed)
fn weigh(p: &Path) -> (u64, u64) {
    let m = super::rules::measure(p, &mut |_| !stopped());
    (m.size, m.newest)
}

fn old_things(k: &Kind, dir: &Path) -> Vec<(PathBuf, u64)> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| !win::is_link(p))
        .map(|p| (weigh(&p), p))
        .filter(|((_, newest), _)| newest + k.hours * 3600 <= now)
        .map(|((size, _), p)| (p, size))
        .collect()
}

pub fn find(k: &Kind, on: &Path) -> Junk {
    let on = norm(&text(on));
    let size = folders(k).iter().filter(|d| norm(&text(d)).starts_with(&on)).flat_map(|d| old_things(k, d)).map(|x| x.1).sum();
    Junk { id: k.id, title: k.title, about: k.about, size }
}

/// Returns the bytes freed and how many things were in use.
pub fn clean(k: &Kind) -> Result<(u64, usize), String> {
    let running = win::processes().into_iter().find(|p| k.programs.iter().any(|x| p.name.eq_ignore_ascii_case(x)));
    if let Some(p) = running {
        return Err(format!("{}: close {} first (look in the tray too).", k.title, p.name));
    }
    let (mut freed, mut kept) = (0, 0);
    for dir in folders(k) {
        // While we hold it, no program can swap the folder for a link to somewhere that matters.
        let Ok(_hold) = win::hold_dir(&dir) else { continue };
        if win::is_link(&dir) || real_path(&text(&dir)) != norm(&text(&dir)) {
            continue;
        }
        for (p, size) in old_things(k, &dir) {
            if stopped() {
                return Ok((freed, kept));
            }
            say(&text(&p));
            // A folder with a file in use can't be renamed. So it goes whole or not at all.
            let gone = p.with_file_name(format!("pcshield-{}.tmp", random_hex(6)));
            if fs::rename(&p, &gone).is_err() {
                kept += 1;
                continue;
            }
            let r = if gone.is_dir() && !win::is_link(&gone) { fs::remove_dir_all(&gone) } else { fs::remove_file(&gone) };
            match r {
                Ok(()) => freed += size,
                Err(e) => {
                    log(format!("cleaning {}: {e}", p.display()));
                    let _ = fs::rename(&gone, &p);
                    kept += 1;
                }
            }
        }
    }
    Ok((freed, kept))
}
