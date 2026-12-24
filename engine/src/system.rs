//! Installed programs, bloatware, startup entries, PC health, processes, Defender status.
use crate::tables::{BLOAT, STORE_BLOAT};
use crate::util::*;
use crate::win::{self, DriveKind, Hive, RegVal};
use crate::paths;
use anyhow::{bail, Result};
use regex_lite::Regex;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------- installed programs
#[derive(Clone, Debug, Serialize)]
pub struct Program {
    /// Registry key name. Per-user ones start with "HKCU\" so they can't stand in for a machine-wide program.
    pub id: String,
    pub per_user: bool,
    pub name: String,
    pub publisher: String,
    pub version: String,
    pub installed: String,
    pub size: u64,
    pub uninstall: String,
    pub location: String,
}

const UNINSTALL: &str = r"Microsoft\Windows\CurrentVersion\Uninstall";

pub fn installed_programs() -> Vec<Program> {
    let mut seen = HashSet::new();
    let mut progs = vec![];
    for (hive, root) in [(Hive::HKLM, r"SOFTWARE"), (Hive::HKLM, r"SOFTWARE\WOW6432Node"), (Hive::HKCU, r"SOFTWARE")] {
        let base = format!("{root}\\{UNINSTALL}");
        for key in win::reg_subkeys(hive, &base) {
            let vals: HashMap<String, RegVal> = win::reg_values(hive, &format!("{base}\\{key}"))
                .into_iter()
                .map(|(k, v)| (k.to_lowercase(), v))
                .collect();
            let text = |n: &str| vals.get(n).map(|v| v.to_string()).unwrap_or_default();
            let int = |n: &str| vals.get(n).and_then(RegVal::as_u64).unwrap_or(0);
            let name = text("displayname");
            if name.trim().is_empty() || int("systemcomponent") == 1 || !text("parentkeyname").is_empty() {
                continue;
            }
            if !seen.insert(name.to_lowercase()) {
                continue;
            }
            let per_user = hive == Hive::HKCU;
            progs.push(Program {
                id: if per_user { format!("HKCU\\{key}") } else { key },
                per_user,
                name,
                publisher: text("publisher"),
                version: text("displayversion"),
                installed: text("installdate"),
                size: int("estimatedsize") * 1024,
                uninstall: text("uninstallstring"),
                location: text("installlocation").trim().trim_matches('"').to_string(),
            });
        }
    }
    progs.sort_by_key(|p| p.name.to_lowercase());
    progs
}

pub fn match_bloat(name: &str, publisher: &str) -> Option<&'static crate::tables::Bloat> {
    let text = format!("{name} {publisher}").to_lowercase();
    BLOAT.iter().find(|b| text.contains(b.key))
}

pub fn bloat_scan(show_all: bool) -> Value {
    let mut rows = vec![];
    for p in installed_programs() {
        let m = match_bloat(&p.name, &p.publisher);
        if m.is_none() && !show_all {
            continue;
        }
        let size_h = if p.size > 0 { human(p.size) } else { String::new() };
        let mut row = serde_json::to_value(&p).unwrap_or_default();
        row["kind"] = json!("win32");
        row["category"] = json!(m.map_or("", |m| m.category));
        row["level"] = json!(m.map_or("", |m| m.level));
        row["advice"] = json!(m.map_or("", |m| m.advice));
        row["size_h"] = json!(size_h);
        rows.push(row);
    }
    for (name, full) in win::store_apps() {
        let low = name.to_lowercase();
        if let Some((_, label)) = STORE_BLOAT.iter().find(|(k, _)| low.contains(k)) {
            rows.push(json!({"id": full, "name": name, "publisher": "Microsoft Store", "kind": "appx",
                "category": "Store app", "level": "optional",
                "advice": format!("{label} - remove if you don't use it"), "size_h": ""}));
        }
    }
    Value::Array(rows)
}

const UNINSTALL_WAIT: Duration = Duration::from_secs(20 * 60);

pub fn uninstall(kind: &str, ident: &str) -> Value {
    if kind == "appx" {
        let r = ps(&format!(
            "try {{ Remove-AppxPackage -Package {} -ErrorAction Stop; 'ok' }} catch {{ 'ERR: ' + $_.Exception.Message }}",
            ps_quote(ident)
        ));
        if r.out.trim().ends_with("ok") && !r.out.contains("ERR:") {
            return json!({"ok": true, "removed": true, "message": "Removed."});
        }
        let why = r.out.replace("ERR: ", "").trim().to_string();
        return fail(if why.is_empty() { "Couldn't remove it.".into() } else { why });
    }
    let progs = installed_programs();
    let per_user_id = format!("HKCU\\{ident}"); // reports saved by 1.2 used bare key names
    let prog = progs.iter().find(|p| p.id == ident).or_else(|| progs.iter().find(|p| p.id == per_user_id));
    let Some(prog) = prog.filter(|p| !p.uninstall.trim().is_empty()) else {
        return fail("No uninstaller registered for this program.");
    };
    let mut cmd = prog.uninstall.clone();
    if cmd.to_lowercase().contains("msiexec") {
        // '/I{GUID}' opens repair, '/X{GUID}' uninstalls
        cmd = Regex::new(r"(?i)/I\s*\{").unwrap().replace_all(&cmd, "/X{").into_owned();
    }
    cmd = quote_exe(&cmd);
    let began = Instant::now();
    // Wait, so several uninstallers don't run at once - Windows Installer only allows one.
    let started = if prog.per_user {
        run_as_user(&cmd, UNINSTALL_WAIT).map(|_| None)
    } else {
        // cmd.exe by full path: %COMSPEC% could point elsewhere
        win::spawn_wait(&sys_exe("cmd"), &format!("/d /s /c \"{cmd}\""), UNINSTALL_WAIT).map_err(|e| e.to_string())
    };
    let code = match started {
        Ok(code) => code,
        Err(e) => {
            let e = if e.is_empty() { "Windows didn't start it.".to_string() } else { e };
            return fail(format!("Couldn't open the uninstaller for {}: {e}", prog.name));
        }
    };
    let gone = !installed_programs().iter().any(|p| p.id == prog.id);
    // what cmd says when it can't find a program
    if !gone && matches!(code, Some(1 | 9009)) && began.elapsed() < Duration::from_secs(2) {
        return fail(format!("The uninstaller for {} didn't open. Try Windows Settings > Apps.", prog.name));
    }
    if !gone {
        json!({"ok": true, "removed": false, "message":
            format!("Opened the uninstaller for {} - finish its prompts if it's still open.", prog.name)})
    } else {
        json!({"ok": true, "removed": true, "message": format!("{} removed.", prog.name)})
    }
}

/// `C:\Program Files\X\un.exe /S` -> `"C:\Program Files\X\un.exe" /S`. Many programs register it without quotes, and
/// then cmd would look for "C:\Program".
fn quote_exe(cmd: &str) -> String {
    let cmd = cmd.trim();
    let exe = exe_from_command(cmd);
    match cmd.get(exe.len()..) {
        Some(rest) if exe.contains(' ') && cmd.starts_with(&exe) && win::is_file(&exe) => format!("\"{exe}\"{rest}"),
        _ => cmd.to_string(),
    }
}

/// Run a per-user program's uninstaller the way Windows does: as the signed-in user, without admin. Its
/// uninstall entry is in the user's registry, which any program the user runs can write - running it with PC
/// Shield's rights would hand that program admin. (It can still ask for admin itself.)
pub fn run_as_user(cmd: &str, wait: Duration) -> Result<(), String> {
    let task = ps_quote(&format!("PC Shield Uninstall {}", random_hex(4)));
    let secs = wait.as_secs();
    let script = format!(
        "$ErrorActionPreference='Stop'; $u=[Security.Principal.WindowsIdentity]::GetCurrent().Name; \
         $a=New-ScheduledTaskAction -Execute {exe} -Argument {args}; \
         $p=New-ScheduledTaskPrincipal -UserId $u -LogonType Interactive -RunLevel Limited; \
         $s=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Hours 2); \
         Register-ScheduledTask -TaskName {task} -Action $a -Principal $p -Settings $s -Force | Out-Null; \
         try {{ Start-ScheduledTask -TaskName {task}; Start-Sleep -Milliseconds 800; $end=(Get-Date).AddSeconds({secs}); \
         while ((Get-ScheduledTask -TaskName {task}).State -in 'Running','Queued' -and (Get-Date) -lt $end) {{ Start-Sleep 1 }} }} \
         finally {{ Unregister-ScheduledTask -TaskName {task} -Confirm:$false }}; 'ok'",
        exe = ps_quote(&sys_exe("cmd")),
        args = ps_quote(&format!("/d /s /c \"{cmd}\"")),
    );
    let r = ps_timeout(&script, wait + Duration::from_secs(120));
    if r.out.trim().ends_with("ok") { Ok(()) } else { Err(r.err.trim().into()) }
}

// ---------------------------------------------------------------- startup
const APPROVED: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved";
const RUN_KEYS: [(Hive, &str, &str, &str); 3] = [
    (Hive::HKCU, r"Software\Microsoft\Windows\CurrentVersion\Run", "Run", "Current user"),
    (Hive::HKLM, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "Run", "All users"),
    (Hive::HKLM, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "Run32", "All users (32-bit)"),
];

/// Windows programs that run other programs or scripts - fine themselves, worth a look at startup.
const SCRIPT_HOSTS: [&str; 13] = [
    "rundll32.exe", "regsvr32.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe",
    "cmd.exe", "conhost.exe", "msiexec.exe", "schtasks.exe", "certutil.exe", "bitsadmin.exe",
];
const USER_DIRS: [&str; 5] =
    [r"\appdata\local\temp", r"\appdata\roaming\", r"\programdata\", r"\users\public\", r"\windows\temp"];

pub fn suspicious_args(cmd: &str) -> bool {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| {
        Regex::new(concat!(
            r"(?i)(-e(nc(odedcommand)?)?\s+[a-z0-9+/=]{20,}|-w(indowstyle)?\s+h(idden)?|frombase64string|",
            r"downloadstring|invoke-expression|\biex\b|https?://|javascript:|vbscript:)"
        ))
        .unwrap()
    })
    .is_match(cmd)
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct StartupItem {
    pub id: String,
    pub name: String,
    pub command: String,
    pub scope: String,
    pub enabled: bool,
    pub exe: String,
    pub signature: String,
    pub signer: String,
    pub publisher: String,
    pub suspicious: bool,
    pub why: String,
}

/// Task Manager's own on/off switch: first byte odd = off.
pub fn startup_enabled(hive: Hive, sub: &str, name: &str) -> bool {
    match win::reg_get(hive, &format!("{APPROVED}\\{sub}"), name) {
        Some(RegVal::Bytes(b)) => b.first().is_none_or(|b| b & 1 == 0),
        _ => true,
    }
}

pub fn exe_from_command(cmd: &str) -> String {
    let cmd = expand_env(cmd.trim());
    if let Some(rest) = cmd.strip_prefix('"') {
        return rest.split('"').next().unwrap_or("").to_string();
    }
    let low = cmd.to_ascii_lowercase(); // same byte positions as cmd
    for ext in [".exe", ".lnk", ".bat", ".cmd", ".vbs", ".ps1", ".js"] {
        if let Some(i) = low.find(ext) {
            return cmd[..i + ext.len()].to_string();
        }
    }
    cmd.split(' ').next().unwrap_or("").to_string()
}

/// "rundll32.exe" -> "C:\Windows\System32\rundll32.exe"
pub fn resolve_exe(exe: &str) -> String {
    if exe.is_empty() || is_abs(exe) {
        return exe.into();
    }
    let file = if exe.to_lowercase().ends_with(".exe") { exe.to_string() } else { format!("{exe}.exe") };
    let p = paths::get();
    let path = win::env("PATH").unwrap_or_default();
    let found = [p.system32.as_str(), p.windows.as_str()]
        .into_iter()
        .chain(path.split(';').map(str::trim).filter(|d| is_abs(d)))
        .map(|d| format!("{}\\{file}", d.trim_end_matches('\\')))
        .find(|c| win::is_file(c));
    found.unwrap_or_else(|| exe.into())
}

/// Startup entries without checking who signed them (quick).
pub fn startup_list() -> Vec<StartupItem> {
    let mut items = vec![];
    for (hive, path, sub, scope) in RUN_KEYS {
        for (name, val) in win::reg_values(hive, path) {
            if name.is_empty() && val.to_string().is_empty() {
                continue; // the key's unused "(Default)" value
            }
            items.push(StartupItem {
                id: format!("{}|{sub}|{name}", hive.name()),
                enabled: startup_enabled(hive, sub, &name),
                command: val.to_string(),
                scope: scope.into(),
                name,
                ..Default::default()
            });
        }
    }
    let p = paths::get();
    for (hive, folder, scope) in
        [(Hive::HKCU, &p.startup_user, "Current user (folder)"), (Hive::HKLM, &p.startup_all, "All users (folder)")]
    {
        let Ok(entries) = std::fs::read_dir(folder) else { continue };
        for e in entries.flatten() {
            let file = e.file_name().to_string_lossy().into_owned();
            if file.eq_ignore_ascii_case("desktop.ini") {
                continue;
            }
            items.push(StartupItem {
                id: format!("{}|StartupFolder|{file}", hive.name()),
                name: file.rsplit_once('.').map_or(file.as_str(), |x| x.0).to_string(),
                command: text(&e.path()),
                scope: scope.into(),
                enabled: startup_enabled(hive, "StartupFolder", &file),
                ..Default::default()
            });
        }
    }
    items
}

pub fn startup_entries() -> Vec<StartupItem> {
    let mut items = startup_list();
    for it in &mut items {
        // a file in the Startup folder is the whole command, spaces and all
        let exe = if it.id.split('|').nth(1) == Some("StartupFolder") { it.command.clone() } else { exe_from_command(&it.command) };
        let exe = if exe.to_lowercase().ends_with(".lnk") { win::resolve_lnk(&exe).unwrap_or(exe) } else { exe };
        it.exe = resolve_exe(&exe);
    }
    let files: Vec<String> = items.iter().map(|i| i.exe.clone()).filter(|e| win::is_file(e)).collect();
    let sigs = win::signatures(&files);
    for it in &mut items {
        let low = it.exe.to_lowercase();
        let (status, signer) = sigs.get(&low).cloned().unwrap_or_else(|| {
            (if win::exists(&it.exe) { "?" } else { "Missing" }.to_string(), String::new())
        });
        let cmd = it.command.to_lowercase();
        let host = SCRIPT_HOSTS.contains(&base_name(&low));
        let odd_host = host && (USER_DIRS.iter().any(|d| cmd.contains(d)) || suspicious_args(&it.command));
        let unsigned = status != "Valid" && USER_DIRS.iter().any(|d| low.contains(d));
        it.suspicious = it.enabled && (odd_host || unsigned);
        if it.suspicious {
            it.why = if odd_host {
                "Windows script host launching something from a user folder or with hidden/encoded options".into()
            } else {
                format!("Unsigned ({status}) and starts from a user-writable folder")
            };
        }
        it.signature = status;
        it.publisher = signer.clone();
        it.signer = signer;
    }
    items
}

pub fn set_startup(id: &str, enabled: bool) -> Result<Value> {
    let mut parts = id.splitn(3, '|');
    let (hive, sub, name) = (parts.next().and_then(Hive::parse), parts.next(), parts.next());
    let (Some(hive), Some(sub @ ("Run" | "Run32" | "StartupFolder")), Some(name)) = (hive, sub, name) else {
        bail!("That isn't a startup item.");
    };
    let mut data = vec![0u8; 12];
    data[0] = if enabled { 2 } else { 3 };
    win::reg_set(hive, &format!("{APPROVED}\\{sub}"), name, &RegVal::Bytes(data))?;
    Ok(ok())
}

// ---------------------------------------------------------------- health
const STORAGE: &str = r"root\Microsoft\Windows\Storage";

fn media_name(v: &Value) -> &'static str {
    match num(v) {
        3 => "HDD",
        4 => "SSD",
        5 => "SCM",
        _ => "Unspecified",
    }
}

fn bus_name(v: &Value) -> String {
    match num(v) {
        1 => "SCSI", 3 => "ATA", 6 => "Fibre Channel", 7 => "USB", 8 => "RAID", 10 => "SAS", 11 => "SATA",
        12 => "SD", 13 => "MMC", 15 => "File Backed Virtual", 16 => "Storage Spaces", 17 => "NVMe",
        n => return n.to_string(),
    }
    .into()
}

fn health_name(v: &Value) -> &'static str {
    match num(v) {
        0 => "Healthy",
        1 => "Warning",
        2 => "Unhealthy",
        _ => "Unknown",
    }
}

/// WMI rows, or none if Windows won't answer (logged).
pub fn rows(ns: &str, query: &str) -> Vec<Obj> {
    win::wmi(ns, query).unwrap_or_else(|e| {
        log(format!("{query}: {e}"));
        vec![]
    })
}

/// WMI gives a drive letter as a character code.
fn letter(v: &Value) -> Option<char> {
    match v {
        Value::Number(_) => char::from_u32(num(v) as u32),
        Value::String(s) => s.chars().next(),
        _ => None,
    }
    .filter(char::is_ascii_alphabetic)
    .map(|c| c.to_ascii_uppercase())
}

/// Drive letter -> disk number.
fn partitions() -> HashMap<char, i64> {
    rows(STORAGE, "SELECT DriveLetter, DiskNumber FROM MSFT_Partition")
        .iter()
        .filter_map(|r| Some((letter(r.get("DriveLetter")?)?, num(r.get("DiskNumber")?))))
        .collect()
}

/// Drive letter -> "SSD" / "HDD" / "Unspecified".
pub fn drive_media() -> HashMap<char, &'static str> {
    let disks: HashMap<i64, &str> = rows(STORAGE, "SELECT DeviceId, MediaType FROM MSFT_PhysicalDisk")
        .iter()
        .filter_map(|r| Some((num(r.get("DeviceId")?), media_name(r.get("MediaType")?))))
        .collect();
    partitions().into_iter().filter_map(|(l, d)| Some((l, *disks.get(&d)?))).collect()
}

/// Drives that can be unplugged.
pub fn usb_drives() -> HashSet<char> {
    let usb: HashSet<i64> = rows(STORAGE, "SELECT DeviceId, BusType FROM MSFT_PhysicalDisk")
        .iter()
        .filter(|r| r.get("BusType").is_some_and(|b| matches!(num(b), 4 | 7 | 9 | 12 | 13))) // FireWire, USB, network, SD, MMC
        .filter_map(|r| Some(num(r.get("DeviceId")?)))
        .collect();
    partitions().into_iter().filter(|(_, d)| usb.contains(d)).map(|(l, _)| l).collect()
}

fn cim(class_and_fields: &str) -> Vec<Obj> {
    rows(r"root\cimv2", class_and_fields)
}

fn joined(rows: &[Obj], field: &str) -> String {
    rows.iter().filter_map(|r| r.get(field)?.as_str()).map(str::trim).collect::<Vec<_>>().join(", ")
}

pub fn diagnostics() -> Value {
    let mut info: Vec<(String, String)> = vec![];
    let mut flags = vec![];
    let mut flag = |level: &str, title: String, text: String| {
        flags.push(json!({"level": level, "title": title, "text": text}));
    };

    let m = win::memory();
    info.push(("Memory".into(), format!("{} ({:.0}% in use)", human(m.total), m.percent)));
    if m.total < 15 << 30 {
        flag("warn", "Under 16 GB of RAM".into(),
            "Games + Discord + a browser can easily fill this. 16-32 GB is the sweet spot.".into());
    }
    if m.percent > 80.0 {
        flag("bad", "Memory nearly full".into(),
            format!("{:.0}% used right now - check the process list below.", m.percent));
    }

    let sys = paths::get().windows.chars().next().unwrap_or('C').to_ascii_uppercase();
    if let Some(c) = win::drives().into_iter().find(|d| d.letter == sys && d.total > 0) {
        let free = c.free as f64 / c.total as f64 * 100.0;
        info.push((format!("{sys}: drive"), format!("{} free of {} ({free:.0}%)", human(c.free), human(c.total))));
        if free < 15.0 {
            flag("bad", format!("{sys}: drive almost full"), "Windows slows down badly under ~15% free space.".into());
        }
    }

    let sysdisk = partitions().get(&sys).copied();
    for d in rows(STORAGE, "SELECT DeviceId, FriendlyName, Size, MediaType, BusType, HealthStatus FROM MSFT_PhysicalDisk") {
        let get = |k: &str| d.get(k).cloned().unwrap_or_default();
        let (id, name) = (num(&get("DeviceId")), get("FriendlyName").as_str().unwrap_or("Disk").trim().to_string());
        let on_c = sysdisk == Some(id);
        let (media, health) = (media_name(&get("MediaType")), health_name(&get("HealthStatus")));
        info.push((
            format!("Disk {id}{}", if on_c { " (Windows)" } else { "" }),
            format!("{name} - {media}, {}, {}, {health}", bus_name(&get("BusType")), human(num(&get("Size")).max(0) as u64)),
        ));
        if on_c && media == "HDD" {
            flag("bad", "Windows is on a hard drive (HDD)".into(), "The #1 cause of slow boots and slow app launches. \
                Moving Windows to an SSD is the single biggest fix.".into());
        }
        if matches!(health, "Warning" | "Unhealthy") {
            flag("bad", format!("Disk health: {health}"), format!("{name} may be failing - back up now."));
        }
    }

    let days = win::uptime().as_secs_f64() / 86400.0;
    info.push(("Uptime".into(), format!("{days:.1} days")));
    if days > 7.0 {
        flag("warn", "No real restart in over a week".into(),
            "Shut down doesn't fully reset Windows (Fast Startup). Use Restart sometimes.".into());
    }

    let plan = run("powercfg", &["/getactivescheme"], Duration::from_secs(20)).out;
    let name = plan.trim().rsplit_once('(').map_or(plan.trim(), |x| x.1).trim_end_matches(')');
    info.push(("Power plan".into(), name.to_string()));
    // the plan's ID, because its name is translated
    if plan.contains("a1841308-3541-4fab-bc81-f71556f20b4a") {
        flag("warn", "Power saver plan".into(), "Switch to Balanced or High performance.".into());
    }

    info.push(("CPU".into(), joined(&cim("SELECT Name FROM Win32_Processor"), "Name")));
    info.push(("GPU".into(), joined(&cim("SELECT Name FROM Win32_VideoController"), "Name")));
    if let Some(o) = cim("SELECT Caption, BuildNumber FROM Win32_OperatingSystem").first() {
        let t = |k: &str| o.get(k).and_then(Value::as_str).unwrap_or("").trim().to_string();
        info.push(("Windows".into(), format!("{} (build {})", t("Caption"), t("BuildNumber"))));
    }

    let mem = cim("SELECT Capacity, Speed, ConfiguredClockSpeed FROM Win32_PhysicalMemory");
    if !mem.is_empty() {
        let field = |k: &str| mem.iter().map(|m| m.get(k).map_or(0, num)).collect::<Vec<_>>();
        let cur = field("ConfiguredClockSpeed").into_iter().min().unwrap_or(0);
        let rated = field("Speed").into_iter().max().unwrap_or(0);
        info.push(("RAM sticks".into(), format!("{} x {} at {cur} MT/s (rated {rated})", mem.len(),
            human(field("Capacity")[0].max(0) as u64))));
        if mem.len() == 1 {
            flag("warn", "Single RAM stick".into(),
                "Single-channel memory roughly halves bandwidth. A matching second stick helps games a lot.".into());
        }
        if cur > 0 && (cur as f64) < rated as f64 * 0.8 {
            flag("warn", "RAM below rated speed".into(),
                "XMP/EXPO is probably off in the BIOS - turning it on is free performance.".into());
        }
    }

    let st = startup_list();
    let on = st.iter().filter(|s| s.enabled).count();
    info.push(("Startup apps".into(), format!("{on} enabled of {}", st.len())));
    if on > 10 {
        flag("warn", format!("{on} apps launch at boot"), "Disable the ones you don't need on the Startup tab.".into());
    }

    let mut size = 0;
    walk_files(&paths::get().temp, &mut |_, n| {
        size += n;
        true
    });
    info.push(("Temp files".into(), human(size)));
    if size > 2 << 30 {
        flag("warn", "Lots of temp files".into(),
            "Settings > System > Storage > Temporary files can clear these.".into());
    }
    json!({"info": info, "flags": flags})
}

pub fn top_processes() -> Value {
    let mut groups: HashMap<String, (u32, f64, u64)> = HashMap::new();
    for p in win::sample_processes(Duration::from_millis(1500)) {
        let g = groups.entry(p.name).or_default();
        g.0 += 1;
        g.1 += p.cpu;
        g.2 += p.mem;
    }
    let mut rows: Vec<_> = groups.into_iter().collect();
    rows.sort_by_key(|r| std::cmp::Reverse(r.1 .2));
    rows.truncate(30);
    rows.into_iter()
        .map(|(name, (count, cpu, mem))| {
            json!({"name": name, "count": count, "cpu": (cpu * 10.0).round() / 10.0, "mem": mem, "mem_h": human(mem)})
        })
        .collect()
}

// ---------------------------------------------------------------- Defender
pub const DEFENDER: &str = r"root\Microsoft\Windows\Defender";

pub fn protection_status() -> Value {
    let products: Vec<Value> = rows(r"root\SecurityCenter2", "SELECT displayName, productState FROM AntiVirusProduct")
        .iter()
        .map(|a| {
            let name = a.get("displayName").and_then(Value::as_str).unwrap_or("");
            let state = (a.get("productState").map_or(0, num) >> 12) & 0xF;
            json!({"name": name, "active": state == 1 || state == 3, "defender": name.to_lowercase().contains("defender")})
        })
        .collect();
    let st = rows(DEFENDER, "SELECT * FROM MSFT_MpComputerStatus").into_iter().next().unwrap_or_default();
    let get = |k: &str| st.get(k).cloned().unwrap_or_default();
    let on = |k: &str| get(k).as_bool().unwrap_or(false);
    let threats: Vec<Value> = crate::scanner::open_threats()
        .unwrap_or_default()
        .iter()
        .map(|t| json!({"name": t["name"], "location": t["location"]}))
        .collect();
    let others: Vec<&Value> = products.iter().filter(|p| p["defender"] == json!(false)).map(|p| &p["name"]).collect();
    json!({
        "others": others,
        "products": products,
        "mode": get("AMRunningMode"),
        "realtime": on("RealTimeProtectionEnabled"),
        "av_enabled": on("AntivirusEnabled"),
        "tamper": on("IsTamperProtected"),
        "defs_updated": cim_time(&get("AntivirusSignatureLastUpdated")).map(|t| t.format("%Y-%m-%d %H:%M").to_string()),
        "defs_version": get("AntivirusSignatureVersion"),
        "threats": threats,
    })
}

pub fn system_drives() -> Vec<win::Drive> {
    win::drives().into_iter().filter(|d| d.kind == DriveKind::Fixed).collect()
}
