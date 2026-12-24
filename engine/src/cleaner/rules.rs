//! What a file or folder is, and what may be done with it. Asked again right before anything is touched.
use crate::shredder::{blocked, real_path, IN_SYSTEM};
use crate::system::{exe_from_command, installed_programs, Program};
use crate::util::*;
use crate::win::{self, Hive};
use crate::paths::{self, Paths};
use serde::Serialize;
use std::path::Path;
use std::time::UNIX_EPOCH;

/// What's inside something, from one walk through it.
#[derive(Clone, Debug, Default)]
pub struct Measure {
    /// Bytes on this drive. Files that are only online don't count.
    pub size: u64,
    pub files: usize,
    /// Seconds since 1970: the last time anything in it was made or changed.
    pub newest: u64,
    /// Videos, photos, music, documents.
    pub personal: u64,
    pub biggest: Vec<(u64, String)>,
    pub programs: Vec<(u64, String)>,
    pub unread: usize,
    pub links: bool,
    pub online: bool,
    pub encrypted: bool,
}

const PERSONAL: &[&str] = &["mp4", "mkv", "mov", "avi", "wmv", "webm", "m4v", "ts", "jpg", "jpeg", "png", "gif", "heic", "raw",
    "cr2", "nef", "psd", "mp3", "flac", "wav", "m4a", "ogg", "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "epub"];
const ARCHIVES: &[&str] = &["zip", "7z", "rar", "iso"];
const INSTALLERS: &[&str] = &["exe", "msi", "iso", "msix", "appx"];

fn ext(p: &Path) -> String {
    p.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default()
}

fn keep_top(list: &mut Vec<(u64, String)>, n: usize, size: u64, p: &Path) {
    if list.len() < n || list.last().is_some_and(|l| size > l.0) {
        let at = list.partition_point(|l| l.0 >= size);
        list.insert(at, (size, text(p)));
        list.truncate(n);
    }
}

impl Measure {
    fn add(&mut self, p: &Path, m: &std::fs::Metadata) {
        for t in [m.modified(), m.created()].into_iter().flatten() {
            self.newest = self.newest.max(t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()));
        }
        if m.is_dir() {
            return;
        }
        let s = win::stored(m);
        self.files += 1;
        self.online |= s.online;
        self.encrypted |= s.encrypted;
        if s.online {
            return;
        }
        let (n, e) = (m.len(), ext(p));
        self.size += n;
        if PERSONAL.contains(&e.as_str()) {
            self.personal += n;
        }
        if e == "exe" {
            keep_top(&mut self.programs, 3, n, p);
        }
        keep_top(&mut self.biggest, 3, n, p);
    }
}

/// `more` hears the size of each file; false stops early.
pub fn measure(top: &Path, more: &mut dyn FnMut(u64) -> bool) -> Measure {
    let mut out = Measure::default();
    let Ok(m) = top.symlink_metadata() else {
        out.unread = 1;
        return out;
    };
    out.add(top, &m);
    if !m.is_dir() {
        out.links = m.file_type().is_symlink();
        more(out.size);
        return out;
    }
    let mut stack = vec![top.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(list) = std::fs::read_dir(&d) else {
            out.unread += 1;
            continue;
        };
        for e in list {
            // the entry already knows all this; asking Windows for each file again takes minutes
            let Some((e, m)) = e.ok().and_then(|e| e.metadata().ok().map(|m| (e, m))) else {
                out.unread += 1;
                continue;
            };
            let p = e.path();
            if m.file_type().is_symlink() {
                out.links = true;
                continue;
            }
            out.add(&p, &m);
            if m.is_dir() {
                stack.push(p);
            } else if !more(m.len()) {
                return out;
            }
        }
    }
    out
}

// ---------------------------------------------------------------- what this PC has on it
pub struct Facts {
    pub paths: Paths,
    programs: Vec<(String, Program)>,
    /// Command lines of Windows services and drivers, lower case.
    services: Vec<String>,
    /// Folders OneDrive, Dropbox and others keep in sync.
    synced: Vec<String>,
}

fn synced_folders() -> Vec<String> {
    const ROOTS: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\SyncRootManager";
    const ONEDRIVE: &str = r"Software\Microsoft\OneDrive\Accounts";
    let mut out = vec![];
    for k in win::reg_subkeys(Hive::HKLM, ROOTS) {
        out.extend(win::reg_values(Hive::HKLM, &format!("{ROOTS}\\{k}\\UserSyncRoots")).into_iter().map(|(_, v)| v.to_string()));
    }
    for k in win::reg_subkeys(Hive::HKCU, ONEDRIVE) {
        out.extend(win::reg_get(Hive::HKCU, &format!("{ONEDRIVE}\\{k}"), "UserFolder").map(|v| v.to_string()));
    }
    out.extend(win::env("OneDrive"));
    out.iter().map(|p| norm(p)).filter(|p| p.len() > 3).collect()
}

fn service_commands() -> Vec<String> {
    const KEY: &str = r"SYSTEM\CurrentControlSet\Services";
    win::reg_subkeys(Hive::HKLM, KEY)
        .iter()
        .flat_map(|s| {
            [win::reg_get(Hive::HKLM, &format!("{KEY}\\{s}"), "ImagePath"),
                win::reg_get(Hive::HKLM, &format!("{KEY}\\{s}\\Parameters"), "ServiceDll")]
        })
        .flatten()
        .map(|v| norm(&expand_env(&v.to_string())))
        .collect()
}

/// Many programs don't register their folder, only their uninstaller.
fn folder_of(p: &Program) -> String {
    if !p.location.is_empty() {
        return norm(&expand_env(&p.location));
    }
    let exe = norm(&exe_from_command(&p.uninstall));
    let shared = ["msiexec", "rundll32", "package cache", "installshield installation information", "steam.exe"];
    if !is_abs(&exe) || shared.iter().any(|s| exe.contains(s)) { String::new() } else { dir_name(&exe).to_string() }
}

/// Is `path` inside `dir`? Both from `norm`.
fn inside(path: &str, dir: &str) -> bool {
    !dir.is_empty() && path.len() > dir.len() && path.starts_with(dir) && path.as_bytes()[dir.len()] == b'\\'
}
fn at_or_in(path: &str, dir: &str) -> bool {
    path == dir || inside(path, dir)
}

/// Folders where game launchers keep one folder per game.
const GAMES: &[&str] = &[r"\steamapps\common", r"\epic games", r"\gog galaxy\games", r"\gog games", r"\ea games", r"\origin games",
    r"\ubisoft game launcher\games"];
const NOT_GAMES: &[&str] = &["launcher", "directxredist", "steamworks shared"];

impl Facts {
    pub fn new() -> Facts {
        let programs = installed_programs().into_iter().map(|p| (folder_of(&p), p)).collect();
        Facts { paths: paths::get(), programs, services: service_commands(), synced: synced_folders() }
    }

    fn program_at(&self, n: &str) -> Option<&Program> {
        self.programs.iter().find(|(d, _)| d == n).map(|(_, p)| p)
    }
    fn program_inside(&self, n: &str) -> Option<&Program> {
        self.programs.iter().find(|(d, _)| inside(d, n)).map(|(_, p)| p)
    }
    /// The installed program a folder called this seems to belong to. No guess is better than a wrong one: people
    /// uninstall what this says.
    fn owner(&self, name: &str) -> Option<&Program> {
        const TOO_COMMON: &[&str] = &["microsoft", "windows", "tools", "common", "program", "programs", "games", "data", "apps", "visual",
            "studio", "server", "client", "driver", "drivers", "update", "updater", "installer", "files", "system", "support", "shared", "temp", "cache"];
        let n = name.to_lowercase();
        if n.len() < 3 || n.starts_with("microsoft") || n.starts_with("visual studio") || TOO_COMMON.contains(&n.as_str()) {
            return None;
        }
        let hit = |t: &str| {
            let t = t.to_lowercase();
            t == n || t.split(|c: char| !c.is_alphanumeric()).any(|w| w == n) || (n.len() > 4 && t.contains(&n))
        };
        let only = |by: fn(&Program) -> &str| {
            let mut all = self.programs.iter().map(|(_, p)| p).filter(|p| hit(by(p)));
            all.next().filter(|_| all.next().is_none())
        };
        self.programs.iter().map(|(_, p)| p).find(|p| p.name.eq_ignore_ascii_case(name)).or_else(|| only(|p| &p.name)).or_else(|| only(|p| &p.publisher))
    }
    fn has_service(&self, n: &str) -> bool {
        let dir = format!("{n}\\");
        self.services.iter().any(|s| s.contains(&dir))
    }
    fn is_synced(&self, n: &str) -> bool {
        let known = |c: &str| ["onedrive", "dropbox", "google drive", "my drive", "iclouddrive", "icloud drive"].contains(&c)
            || c.starts_with("onedrive - ");
        self.synced.iter().any(|s| at_or_in(n, s) || inside(s, n)) || n.split('\\').any(known)
    }

    /// Too much in one: show what's in it instead.
    pub fn look_inside(&self, path: &Path) -> bool {
        let n = norm(&text(path));
        let p = &self.paths;
        let personal: Vec<String> = p.personal.iter().map(|d| norm(d)).filter(|d| !d.is_empty()).collect();
        let places = [&p.program_files, &p.program_files_x86, &p.program_data, &p.profile, &p.app_data, &p.local_app_data];
        let places = places.iter().map(|d| norm(d)).filter(|d| !d.is_empty());
        if places.chain(personal.clone()).any(|d| at_or_in(&d, &n)) || n == format!("{}\\programs", norm(&p.local_app_data)) {
            return !self.is_synced(&n) || personal.iter().any(|d| inside(d, &n));
        }
        if at_or_in(&n, &norm(&p.windows)) || personal.iter().chain([&norm(&p.program_data)]).any(|d| inside(&n, d)) {
            return false;
        }
        GAMES.iter().any(|g| n.ends_with(g) || (*g == GAMES[0] && (n.ends_with(r"\steamapps") || path.join("steamapps").join("common").is_dir())))
            || path.join("Games").is_dir() && n.ends_with(r"\gog galaxy") // its games sit next to the launcher
            || self.program_at(&n).is_none() && self.program_inside(&n).is_some()
    }
}

// ---------------------------------------------------------------- the answer
#[derive(Clone, Debug, Default, Serialize)]
pub struct Verdict {
    /// yours, program, data, unsure, leave
    pub group: &'static str,
    pub title: String,
    pub about: String,
    pub recycle: bool,
    pub movable: bool,
    /// Why it can't be moved, when that isn't obvious.
    pub no_move: String,
    /// Name to look for on the Bloatware page.
    pub uninstall: Option<String>,
    /// Fine on a drive that may be unplugged.
    pub usb_ok: bool,
}

fn leave(title: impl Into<String>, about: impl Into<String>) -> Verdict {
    Verdict { group: "leave", title: title.into(), about: about.into(), ..Default::default() }
}

/// Folders and files at the top of a drive that people wonder about.
const KNOWN: &[(&str, &str, &str)] = &[
    ("windows", "Windows", "Windows itself. It really takes less than this: many files are counted twice."),
    ("windows.old", "Your previous Windows", "Left by a big update, in case you want to go back. Windows' own Storage page removes it safely."),
    ("$windows.~bt", "Windows update files", "Windows' own Storage page removes these safely."),
    ("$windows.~ws", "Windows update files", "Windows' own Storage page removes these safely."),
    ("$winreagent", "Windows update files", "Used to repair Windows after a failed update."),
    ("$sysreset", "Windows reset files", "Left by resetting this PC."),
    ("$recycle.bin", "Recycle Bin", "Things you deleted. To get this space back, right-click the Recycle Bin on the desktop and pick Empty."),
    ("system volume information", "Restore points", "Windows keeps System Restore points here."),
    ("recovery", "Windows recovery", "Needed to repair or reset Windows."),
    ("boot", "Windows start-up", "Needed to start Windows."),
    ("efi", "Windows start-up", "Needed to start Windows."),
    ("perflogs", "Windows logs", "Windows' own, normally almost empty."),
    ("inetpub", "Windows folder", "Made by a Windows security update. Leave it, even if it's empty."),
    ("msocache", "Microsoft Office setup files", "Office uses these to repair itself."),
    ("config.msi", "Installer files", "Used by Windows while installing programs."),
    ("pagefile.sys", "Windows memory file", "Windows uses this when memory runs full, and manages its size."),
    ("swapfile.sys", "Windows memory file", "Windows uses this when memory runs full."),
    ("hiberfil.sys", "Hibernation file", "Holds what's in memory while the PC hibernates, and speeds up start-up."),
    ("xboxgames", "Xbox app games", "The Xbox app can move these itself: open a game's page, then Manage > Files."),
    ("windowsapps", "Microsoft Store apps", "Move or uninstall these in Windows Settings > Apps."),
    ("wpsystem", "Microsoft Store apps", "Data of Store apps kept on this drive."),
    ("wudownloadcache", "Windows update files", "Windows cleans this up by itself."),
    ("pc shield moved", "Moved here by PC Shield", "Things you moved from another drive. They're still in use: bring them back under \"Moved by PC Shield\"."),
];

/// Unknown to most people, but not to us.
const DRIVERS: &[(&str, &str)] = &[
    ("amd", "Files AMD's driver setup unpacked"), ("nvidia", "Files NVIDIA's driver setup unpacked"),
    ("intel", "Logs and files from Intel's driver setup"), ("dell", "Files from Dell's own tools"),
    ("hp", "Files from HP's own tools"), ("swsetup", "HP's driver setup files"), ("drivers", "Driver files, probably from the PC's maker"),
    ("esd", "Windows setup files from the Media Creation Tool"),
];

/// Data folders of programs that don't take well to being moved, or that hold passwords.
const DATA_STAYS: &[(&str, &str)] = &[
    ("microsoft", "Windows and Microsoft programs keep their settings here."), ("packages", "Settings and data of Microsoft Store apps."),
    ("windowsapps", "Microsoft Store apps."), ("temp", "Temporary files. See \"Safe to clean\"."),
    ("connecteddevicesplatform", "Part of Windows."), ("comms", "Part of Windows."), ("publishers", "Part of Windows."),
    ("virtualstore", "Settings Windows keeps for older programs."), ("package cache", "Installers Windows needs to repair or remove programs."),
    ("google", "Google Chrome's profile: bookmarks, passwords, history."), ("mozilla", "Firefox's profile: bookmarks, passwords, history."),
    ("bravesoftware", "Brave's profile: bookmarks, passwords, history."), ("opera software", "Opera's profile: bookmarks, passwords, history."),
    ("vivaldi", "Vivaldi's profile: bookmarks, passwords, history."), ("1password", "Your password manager's data."),
    ("bitwarden", "Your password manager's data."), ("keepass", "Your password manager's data."), ("docker", "Docker's virtual disks."),
    ("wsl", "Linux on Windows."),
];

/// Folders programs make inside Documents.
const NOT_REALLY_DOCUMENTS: &[&str] = &["my games", "saved games", "rockstar games", "electronic arts", "ea games", "powershell",
    "windowspowershell", "outlook files", "custom office templates", "visual studio 2019", "visual studio 2022", "arduino",
    "square enix", "warframe", "paradox interactive", "euro truck simulator 2"];

pub fn judge(path: &Path, m: &Measure, f: &Facts) -> Verdict {
    let mut v = kind(path, m, f);
    let n = norm(&text(path));
    let stop = if v.group == "leave" {
        None
    } else if m.links {
        Some("It has links to other places in it.")
    } else if m.online {
        Some("Some of it is only online.")
    } else if m.encrypted {
        Some("Some of it is encrypted for your account.")
    } else if m.unread > 0 {
        Some("Some of it can't be opened.")
    } else if f.has_service(&n) {
        Some("A Windows service or driver runs from it, which has to be there before other drives are ready.")
    } else {
        None
    };
    if let Some(why) = stop {
        v.movable = false;
        v.no_move = why.into();
        // links and encrypted files survive the Recycle Bin; the rest might not, or something needs them
        v.recycle &= (m.links || m.encrypted) && !m.online && m.unread == 0 && !f.has_service(&n);
    }
    v
}

fn kind(path: &Path, m: &Measure, f: &Facts) -> Verdict {
    let full = text(path);
    let n = norm(&full);
    let name = base_name(&full).to_string();
    let low = name.to_lowercase();
    let p = &f.paths;
    let top = path.parent().is_some_and(|d| d.parent().is_none());

    if path.to_str().is_none() {
        return leave(name, "Its name can't be read properly.");
    }
    if win::is_link(path) {
        return leave(name, "A link to somewhere else. It takes no space.");
    }
    if top {
        if let Some((_, title, about)) = KNOWN.iter().find(|k| k.0 == low) {
            return leave(*title, *about);
        }
    }
    if real_path(&full) != n {
        return leave(name, "Reached through a link.");
    }
    let why = blocked(&full);
    if let Some(why) = why.filter(|w| *w != IN_SYSTEM) {
        return leave(name, format!("Left alone: {why}."));
    }
    if at_or_in(&n, &norm(&p.windows)) {
        return leave("Windows", "Part of Windows.");
    }
    let own = [text(&p.exe), text(&p.install_exe), text(&p.data)].map(|x| norm(&x));
    if own.iter().any(|o| at_or_in(o, &n) || at_or_in(&n, o)) || n.split('\\').any(|c| c == "pc shield moved") {
        return leave("PC Shield", "PC Shield's own files, or things it moved here.");
    }
    if at_or_in(&n, &norm(&p.program_data)) {
        let about = match f.owner(&name) {
            Some(o) => format!("Data {} keeps for everyone who uses this PC.", o.name),
            None => "Data a program keeps for everyone who uses this PC. Services often need it before you sign in.".into(),
        };
        return leave(name, about);
    }
    let profile = norm(&p.profile);
    let users = dir_name(&profile);
    if at_or_in(&n, users) && !at_or_in(&n, &profile) {
        return leave(name, "Belongs to another account on this PC.");
    }
    if f.is_synced(&n) {
        return leave(name, "Kept in sync with the cloud. Changes here would reach your other devices too. To save space, \
            right-click it in Explorer and pick \"Free up space\".");
    }

    let in_program_files = why.is_some();
    if path.is_dir() {
        let game = GAMES.iter().find(|g| dir_name(&n).ends_with(*g)).filter(|_| !NOT_GAMES.contains(&low.as_str()));
        let program = f.program_at(&n).filter(|x| !(in_program_files && x.per_user));
        if program.is_some_and(|x| x.publisher.to_lowercase().starts_with("microsoft")) {
            return Verdict { uninstall: program.map(|x| x.name.clone()), ..leave(name, "A Microsoft program. They're too tied to Windows to move.") };
        }
        if game.is_some() || program.is_some() && low != "common files" {
            let steam = game == Some(&GAMES[0]);
            let title = program.map_or(name.clone(), |x| x.name.clone());
            let about = if steam {
                "A Steam game. Uninstall it in Steam, or move it here or in Steam (Properties > Installed Files).".into()
            } else if game.is_some() {
                "A game. Uninstall it in its launcher if you don't play it.".to_string()
            } else {
                format!("An installed program{}. Don't use it? Uninstall it rather than deleting the folder.",
                    program.filter(|x| !x.publisher.is_empty()).map_or(String::new(), |x| format!(" by {}", x.publisher.trim_end_matches('.'))))
            };
            let uninstall = program.filter(|x| !x.uninstall.is_empty()).map(|x| x.name.clone());
            return Verdict { group: "program", title, about, movable: true, uninstall, ..Default::default() };
        }
    }
    if in_program_files {
        if low == "windowsapps" {
            return leave("Microsoft Store apps", "Move or uninstall these in Windows Settings > Apps.");
        }
        if low.starts_with("windows") || low.starts_with("microsoft") || ["common files", "dotnet", "msbuild", "reference assemblies",
            "internet explorer", "modifiablewindowsapps"].contains(&low.as_str()) {
            return leave(name, "Part of Windows or of Microsoft's programs, and shared by others.");
        }
        let about = match f.owner(&name) {
            Some(o) => format!("Seems to be part of {}. Uninstall that if you don't use it.", o.name),
            None => "Part of a program, but Windows doesn't say which one.".into(),
        };
        return Verdict { uninstall: f.owner(&name).map(|o| o.name.clone()), ..leave(name, about) };
    }

    let (local, roaming) = (norm(&p.local_app_data), norm(&p.app_data));
    let app_data = format!("{profile}\\appdata");
    if [&local, &roaming, &app_data].iter().any(|d| inside(&n, d)) {
        let first = [&local, &roaming].iter().find(|d| inside(&n, d)).map(|d| &n[d.len() + 1..]);
        let Some(first) = first else {
            return leave(name, "Settings and saves of games and web browsers.");
        };
        if let Some((_, about)) = DATA_STAYS.iter().find(|d| first.split('\\').next() == Some(d.0)) {
            return leave(name, *about);
        }
        let about = match f.owner(&name) {
            Some(o) => format!("Settings and data of {}. Uninstall that if you don't use it.", o.name),
            None => "Settings and data of a program. None of your installed programs has this name, so it may be left over - or \
                belong to one that uses another name.".into(),
        };
        let uninstall = f.owner(&name).map(|o| o.name.clone());
        let whole = !first.contains('\\') && path.is_dir();
        return Verdict { group: "data", title: name, about, movable: whole, uninstall, ..Default::default() };
    }

    let personal = p.personal.iter().map(|d| norm(d)).find(|d| inside(&n, d));
    if let Some(dir) = personal {
        if let Some(o) = f.program_at(&n).or_else(|| f.program_inside(&n)) {
            return leave(name, format!("{} is installed in here.", o.name));
        }
        if NOT_REALLY_DOCUMENTS.contains(&low.as_str()) {
            return Verdict { group: "data", title: name, about: "Programs or games keep settings and saves here.".into(), movable: true, ..Default::default() };
        }
        let about = if path.is_dir() {
            if dir.ends_with("documents") { "Your folder. Programs sometimes keep saves or settings in Documents, so look inside first." } else { "Your folder." }
        } else if INSTALLERS.contains(&ext(path).as_str()) {
            "A setup file or disc image. Once installed, you normally don't need it any more."
        } else if ARCHIVES.contains(&ext(path).as_str()) {
            "An archive. If you've unpacked it, you probably don't need it any more."
        } else {
            "Your file."
        };
        return Verdict { group: "yours", title: name, about: about.into(), recycle: true, movable: true, usb_ok: true, ..Default::default() };
    }
    if at_or_in(&n, &profile) {
        if path.is_file() {
            return leave(name, "Windows or a program keeps this in your user folder.");
        }
        let about = "A program keeps its settings or downloads here.".to_string();
        return Verdict { group: "data", title: name, about, movable: true, ..Default::default() };
    }

    // loose on a drive
    if let Some(o) = f.program_inside(&n) {
        return Verdict { group: "program", title: name, about: format!("{} is installed in here.", o.name), movable: true,
            uninstall: Some(o.name.clone()), ..Default::default() };
    }
    if path.is_file() && (!top || (PERSONAL.contains(&ext(path).as_str()) || ARCHIVES.contains(&ext(path).as_str()))) || m.size > 0 && m.personal * 10 >= m.size * 9 && m.programs.is_empty() {
        let about = "Almost all videos, photos, music or documents. Probably yours.";
        return Verdict { group: "yours", title: name, about: about.into(), recycle: true, movable: true, usb_ok: true, ..Default::default() };
    }
    let about = match (top.then(|| DRIVERS.iter().find(|d| d.0 == low)).flatten(), f.owner(&name)) {
        (Some((_, about)), _) => format!("{about}. Often left over, but PC Shield can't be sure."),
        (_, Some(o)) => format!("Has the same name as {}, so it probably belongs to it.", o.name),
        _ => "PC Shield doesn't know this one. The biggest files inside may give you an idea.".into(),
    };
    Verdict { group: "unsure", title: name, about, movable: path.is_dir(), ..Default::default() }
}
