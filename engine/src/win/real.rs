//! Direct Windows calls. Everything here answers in milliseconds; the Python version asked PowerShell, which takes a
//! second or more just to start.
use super::*;
use crate::paths::Paths;
use crate::util::{base_name, lock, Output, TIMED_OUT};
use anyhow::{anyhow, Context, Result};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::{self, Read};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, Once};
use std::time::{Duration, Instant};
use windows::core::{Interface, BSTR, GUID, HSTRING, PCWSTR, PWSTR};
use windows::Win32::Foundation::*;
use windows::Win32::Globalization::{MultiByteToWideChar, CP_OEMCP, MULTI_BYTE_TO_WIDE_CHAR_FLAGS};
use windows::Win32::NetworkManagement::Rras::*;
use windows::Win32::Security::Authorization::*;
use windows::Win32::Security::*;
use windows::Win32::Storage::FileSystem::*;
use windows::Win32::System::Com::*;
use windows::Win32::System::Diagnostics::Debug::{SetErrorMode, SEM_FAILCRITICALERRORS};
use windows::Win32::System::Diagnostics::ToolHelp::*;
use windows::Win32::System::JobObjects::*;
use windows::Win32::System::ProcessStatus::*;
use windows::Win32::System::Services::*;
use windows::Win32::System::SystemInformation::*;
use windows::Win32::System::TaskScheduler::*;
use windows::Win32::System::Threading::*;
use windows::Win32::System::Variant::VARIANT;
use windows::Win32::UI::Shell::*;
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWMINNOACTIVE;

/// Text up to the first zero.
pub(super) fn from_wide(w: &[u16]) -> String {
    String::from_utf16_lossy(&w[..w.iter().position(|c| *c == 0).unwrap_or(w.len())])
}

/// A handle that closes itself.
pub(super) struct Owned(pub HANDLE);
impl Drop for Owned {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

// ---------------------------------------------------------------- folders
fn known(id: &GUID) -> String {
    unsafe {
        let Ok(p) = SHGetKnownFolderPath(id, KF_FLAG_DONT_VERIFY, None) else { return String::new() };
        let s = p.to_string().unwrap_or_default();
        CoTaskMemFree(Some(p.0 as _));
        s
    }
}

pub fn discover_paths() -> Paths {
    let or = |id: &GUID, default: &str| Some(known(id)).filter(|s| !s.is_empty()).unwrap_or_else(|| default.into());
    let program_data = or(&FOLDERID_ProgramData, r"C:\ProgramData");
    let program_files = or(&FOLDERID_ProgramFiles, r"C:\Program Files");
    let windows = or(&FOLDERID_Windows, r"C:\Windows");
    let system32 = or(&FOLDERID_System, &format!("{windows}\\System32"));
    let local_app_data = known(&FOLDERID_LocalAppData);
    Paths {
        data: format!("{program_data}\\PCShield").into(),
        old_data: format!("{local_app_data}\\PCShield").into(),
        program_files_x86: known(&FOLDERID_ProgramFilesX86),
        hosts: format!("{system32}\\drivers\\etc\\hosts").into(),
        install_exe: format!("{program_files}\\PC Shield\\PCShield.exe").into(),
        exe: std::env::current_exe().unwrap_or_default(),
        temp: std::env::temp_dir(),
        profile: known(&FOLDERID_Profile),
        app_data: known(&FOLDERID_RoamingAppData),
        public: known(&FOLDERID_Public),
        desktop: known(&FOLDERID_Desktop),
        start_menu: known(&FOLDERID_Programs),
        startup_user: known(&FOLDERID_Startup),
        startup_all: known(&FOLDERID_CommonStartup),
        personal: [
            FOLDERID_Desktop, FOLDERID_Documents, FOLDERID_Downloads, FOLDERID_Pictures, FOLDERID_Videos,
            FOLDERID_Music, FOLDERID_SkyDrive, FOLDERID_PublicDesktop, FOLDERID_PublicDocuments,
        ]
        .iter()
        .map(known)
        .filter(|s| !s.is_empty())
        .collect(),
        program_data,
        program_files,
        windows,
        system32,
        local_app_data,
    }
}

// ---------------------------------------------------------------- running programs
fn decode(b: &[u8]) -> String {
    if let Ok(s) = std::str::from_utf8(b) {
        return s.trim_start_matches('\u{feff}').to_string();
    }
    unsafe {
        // old console tools answer in the PC's own code page
        let n = MultiByteToWideChar(CP_OEMCP, MULTI_BYTE_TO_WIDE_CHAR_FLAGS(0), b, None);
        let mut w = vec![0u16; n.max(0) as usize];
        MultiByteToWideChar(CP_OEMCP, MULTI_BYTE_TO_WIDE_CHAR_FLAGS(0), b, Some(&mut w));
        String::from_utf16_lossy(&w)
    }
}

fn command(exe: &str) -> Command {
    let mut c = Command::new(exe);
    // from System32, so no tool ever picks up a file lying around in Downloads
    c.current_dir(crate::paths::get().system32).creation_flags(CREATE_NO_WINDOW.0);
    c
}

fn wait(child: &mut std::process::Child, timeout: Duration) -> io::Result<Option<i32>> {
    let ms = timeout.as_millis().min(u32::MAX as u128 - 1) as u32;
    let done = unsafe { WaitForSingleObject(HANDLE(child.as_raw_handle()), ms) } == WAIT_OBJECT_0;
    Ok(if done { child.wait()?.code() } else { None })
}

pub fn run(exe: &str, args: &[&str], timeout: Duration) -> Output {
    let failed = |e: String| Output { code: -1, out: String::new(), err: e };
    let child = command(exe).args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn();
    let mut child = match child {
        Ok(c) => c,
        Err(e) => return failed(format!("Couldn't start {}: {e}", base_name(exe))),
    };
    // a job, so that giving up also stops whatever it started
    let job = unsafe { CreateJobObjectW(None, PCWSTR::null()) }.ok().map(Owned);
    if let Some(j) = &job {
        let _ = unsafe { AssignProcessToJobObject(j.0, HANDLE(child.as_raw_handle())) };
    }
    let collect = |mut pipe: Box<dyn Read + Send>| {
        let buf = Arc::new(Mutex::new(vec![]));
        let to = buf.clone();
        let t = std::thread::spawn(move || {
            let mut b = [0; 8192];
            while let Ok(n @ 1..) = pipe.read(&mut b) {
                lock(&to).extend_from_slice(&b[..n]);
            }
        });
        (buf, t)
    };
    let (out, t1) = collect(Box::new(child.stdout.take().expect("piped")));
    let (err, t2) = collect(Box::new(child.stderr.take().expect("piped")));
    let code = wait(&mut child, timeout);
    if !matches!(code, Ok(Some(_))) {
        if let Some(j) = &job {
            let _ = unsafe { TerminateJobObject(j.0, 1) };
        }
        let _ = child.kill();
    }
    // a program left running in the background may keep the pipes open: don't wait for it
    let end = Instant::now() + Duration::from_secs(3);
    while !(t1.is_finished() && t2.is_finished()) && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(2));
    }
    let (out, err) = (decode(&lock(&out)), decode(&lock(&err)));
    match code {
        Ok(Some(code)) => Output { code, out, err },
        Ok(None) => Output { code: TIMED_OUT, out, err: format!("Timed out after {} s", timeout.as_secs()) },
        Err(e) => failed(e.to_string()),
    }
}

/// `raw_args` go in as they are: uninstall commands come with their own quoting. Waits, but never kills.
pub fn spawn_wait(exe: &str, raw_args: &str, timeout: Duration) -> io::Result<Option<i32>> {
    wait(&mut command(exe).raw_arg(raw_args).spawn()?, timeout)
}

// ---------------------------------------------------------------- registry
fn hive(h: Hive) -> winreg::RegKey {
    winreg::RegKey::predef(match h {
        Hive::HKCU => winreg::enums::HKEY_CURRENT_USER,
        Hive::HKLM => winreg::enums::HKEY_LOCAL_MACHINE,
    })
}

fn value(b: &[u8], kind: winreg::enums::RegType) -> Option<RegVal> {
    use winreg::enums::RegType::*;
    let text = || {
        let w: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        String::from_utf16_lossy(&w)
    };
    Some(match kind {
        REG_SZ | REG_EXPAND_SZ => RegVal::str(text().split('\0').next().unwrap_or("")), // Windows stops there too
        REG_MULTI_SZ => RegVal::Str(text().trim_end_matches('\0').replace('\0', "; ")),
        REG_DWORD => RegVal::Dword(u32::from_le_bytes(b.get(..4)?.try_into().ok()?)),
        REG_QWORD => RegVal::Qword(u64::from_le_bytes(b.get(..8)?.try_into().ok()?)),
        _ => RegVal::Bytes(b.to_vec()),
    })
}

pub fn reg_get(h: Hive, path: &str, name: &str) -> Option<RegVal> {
    let v = hive(h).open_subkey(path).ok()?.get_raw_value(name).ok()?;
    value(&v.bytes, v.vtype)
}

pub fn reg_set(h: Hive, path: &str, name: &str, v: &RegVal) -> io::Result<()> {
    use winreg::enums::{RegType::REG_BINARY, KEY_SET_VALUE};
    let (k, _) = hive(h).create_subkey_with_flags(path, KEY_SET_VALUE)?;
    match v {
        RegVal::Dword(n) => k.set_value(name, n),
        RegVal::Qword(n) => k.set_value(name, n),
        RegVal::Str(s) => k.set_value(name, s),
        RegVal::Bytes(b) => k.set_raw_value(name, &winreg::RegValue { bytes: b.clone().into(), vtype: REG_BINARY }),
    }
}

/// Fine if it's already gone.
pub fn reg_delete(h: Hive, path: &str, name: &str) -> io::Result<()> {
    let r = hive(h).open_subkey_with_flags(path, winreg::enums::KEY_SET_VALUE).and_then(|k| k.delete_value(name));
    match r {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        r => r,
    }
}

pub fn reg_subkeys(h: Hive, path: &str) -> Vec<String> {
    hive(h).open_subkey(path).map(|k| k.enum_keys().map_while(|k| k.ok()).collect()).unwrap_or_default()
}

pub fn reg_values(h: Hive, path: &str) -> Vec<(String, RegVal)> {
    use windows::Win32::System::Registry::{RegEnumValueW, HKEY};
    use winreg::enums::RegType::*;
    let Ok(k) = hive(h).open_subkey(path) else { return vec![] };
    let key = HKEY(k.raw_handle() as _);
    let (mut out, mut name, mut data) = (vec![], vec![0u16; 16384], vec![0u8; 4096]);
    let mut i = 0;
    // Not winreg's own list: it skips values whose names aren't proper text, where malware could hide.
    loop {
        let (mut nlen, mut dlen, mut kind) = (name.len() as u32, data.len() as u32, 0u32);
        let r = unsafe {
            RegEnumValueW(key, i, Some(PWSTR(name.as_mut_ptr())), &mut nlen, None, Some(&mut kind), Some(data.as_mut_ptr()), Some(&mut dlen))
        };
        match r {
            ERROR_MORE_DATA if dlen as usize > data.len() => {
                data.resize(dlen as usize, 0);
                continue;
            }
            ERROR_MORE_DATA => {} // can't happen: names are at most 16383 long
            ERROR_SUCCESS => {
                let kind = match kind {
                    1 => REG_SZ,
                    2 => REG_EXPAND_SZ,
                    4 => REG_DWORD,
                    7 => REG_MULTI_SZ,
                    11 => REG_QWORD,
                    _ => REG_BINARY,
                };
                if let Some(v) = value(&data[..dlen as usize], kind) {
                    out.push((String::from_utf16_lossy(&name[..nlen as usize]), v));
                }
            }
            _ => return out, // the end, or the key was deleted meanwhile
        }
        i += 1;
    }
}

// ---------------------------------------------------------------- COM
/// Run on a fresh thread with COM set up. If Windows never answers, give up instead of hanging the screen.
fn com<T: Send + 'static>(model: COINIT, f: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    com_within(model, Duration::from_secs(60), f)
}

fn com_within<T: Send + 'static>(model: COINIT, limit: Duration, f: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || unsafe {
        if let Err(e) = CoInitializeEx(None, model).ok() {
            let _ = tx.send(Err(e.into()));
            return;
        }
        static SECURITY: Once = Once::new();
        SECURITY.call_once(|| {
            // WMI needs "impersonate"; fails harmlessly when something already set it
            let _ = CoInitializeSecurity(None, -1, None, None, RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE,
                None, EOAC_NONE, None);
        });
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or_else(|_| Err(anyhow!("unexpected error")));
        let _ = tx.send(r);
        CoUninitialize();
    });
    rx.recv_timeout(limit).map_err(|_| anyhow!("Windows didn't answer in time"))?
}

fn wmi_json(v: wmi::Variant) -> Value {
    use wmi::Variant::*;
    match v {
        String(s) => json!(s),
        I1(n) => json!(n),
        I2(n) => json!(n),
        I4(n) => json!(n),
        I8(n) => json!(n),
        R4(n) => json!(n),
        R8(n) => json!(n),
        Bool(b) => json!(b),
        UI1(n) => json!(n),
        UI2(n) => json!(n),
        UI4(n) => json!(n),
        UI8(n) => json!(n),
        Array(a) => a.into_iter().map(wmi_json).collect(),
        _ => Value::Null,
    }
}

pub fn wmi(ns: &str, query: &str) -> Result<Vec<Map<String, Value>>> {
    let (ns, query) = (ns.to_string(), query.to_string());
    com(COINIT_MULTITHREADED, move || {
        let c = wmi::WMIConnection::with_namespace_path(&ns)?;
        let rows: Vec<HashMap<String, wmi::Variant>> = c.raw_query(&query)?;
        Ok(rows.into_iter().map(|r| r.into_iter().map(|(k, v)| (k, wmi_json(v))).collect()).collect())
    })
}

pub fn resolve_lnk(p: &str) -> Option<String> {
    let p = HSTRING::from(p);
    com(COINIT_APARTMENTTHREADED, move || unsafe {
        let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
        link.cast::<IPersistFile>()?.Load(&p, STGM_READ)?;
        let mut buf = [0u16; 1024];
        link.GetPath(&mut buf, std::ptr::null_mut(), 0)?;
        Ok(from_wide(&buf))
    })
    .ok()
    .filter(|s| !s.is_empty())
}

pub fn write_shortcut(lnk: &str, target: &str, args: &str, dir: &str, icon: &str, about: &str) -> Result<()> {
    let [lnk, target, args, dir, icon, about] = [lnk, target, args, dir, icon, about].map(HSTRING::from);
    com(COINIT_APARTMENTTHREADED, move || unsafe {
        let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
        link.SetPath(&target)?;
        link.SetArguments(&args)?;
        link.SetWorkingDirectory(&dir)?;
        link.SetIconLocation(&icon, 0)?;
        link.SetDescription(&about)?;
        link.SetShowCmd(SW_SHOWMINNOACTIVE)?; // no console flashing up
        link.cast::<IPersistFile>()?.Save(&lnk, true)?;
        Ok(())
    })
    .context("Couldn't write the shortcut")
}

/// Task Scheduler dates count days since 30 December 1899, local time.
fn date_text(d: f64) -> String {
    let t = chrono::NaiveDate::from_ymd_opt(1899, 12, 30)
        .and_then(|day| day.and_hms_opt(0, 0, 0))
        .and_then(|t| t.checked_add_signed(chrono::Duration::seconds((d * 86400.0).round() as i64)));
    match t {
        Some(t) if chrono::Datelike::year(&t) > 2000 => t.format("%Y-%m-%d %H:%M").to_string(),
        _ => String::new(),
    }
}

/// "2026-01-31T03:00:00", with or without a time zone -> "03:00" here
fn start_text(s: &str) -> String {
    match chrono::DateTime::parse_from_rfc3339(s) {
        Ok(t) => t.with_timezone(&chrono::Local).format("%H:%M").to_string(),
        Err(_) => s.get(11..16).unwrap_or("").to_string(),
    }
}

pub fn task(name: &str) -> Option<TaskInfo> {
    let name = name.to_string();
    com(COINIT_MULTITHREADED, move || unsafe {
        let svc: ITaskService = CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER)?;
        let no = VARIANT::default();
        svc.Connect(&no, &no, &no, &no)?;
        let t = svc.GetFolder(&BSTR::from("\\"))?.GetTask(&BSTR::from(name))?;
        let def = t.Definition()?;
        let mut info = TaskInfo {
            enabled: t.State()? != TASK_STATE_DISABLED,
            next: t.NextRunTime().map(date_text).unwrap_or_default(),
            last: t.LastRunTime().map(date_text).unwrap_or_default(),
            ..Default::default()
        };
        if let Ok(a) = def.Actions().and_then(|a| a.get_Item(1)).and_then(|a| a.cast::<IExecAction>()) {
            let mut p = BSTR::new();
            a.Path(&mut p)?;
            info.execute = p.to_string();
        }
        if let Ok(tr) = def.Triggers().and_then(|t| t.get_Item(1)) {
            let mut b = BSTR::new();
            if tr.StartBoundary(&mut b).is_ok() {
                info.start = start_text(&b.to_string());
            }
            if let Ok(w) = tr.cast::<IWeeklyTrigger>() {
                let mut days = 0i16;
                w.DaysOfWeek(&mut days)?;
                (info.weekly, info.days) = (true, days as u16);
            }
        }
        Ok(info)
    })
    .ok()
}

pub fn store_apps() -> Vec<(String, String)> {
    use windows::Management::Deployment::{PackageManager, PackageTypes};
    com(COINIT_MULTITHREADED, || {
        let me = HSTRING::new(); // the current user
        let all = PackageManager::new()?.FindPackagesByUserSecurityIdWithPackageTypes(&me, PackageTypes::Main)?;
        let mut out = vec![];
        for p in all {
            let id = p.Id()?;
            out.push((id.Name()?.to_string(), id.FullName()?.to_string()));
        }
        Ok(out)
    })
    .unwrap_or_else(|e| {
        crate::util::log(format!("listing Store apps: {e:#}"));
        vec![]
    })
}

// ---------------------------------------------------------------- files
pub fn env(name: &str) -> Option<String> {
    std::env::var(name).ok()
}
pub fn is_file(p: &str) -> bool {
    Path::new(p).is_file()
}
pub fn is_dir(p: &str) -> bool {
    Path::new(p).is_dir()
}
pub fn exists(p: &str) -> bool {
    Path::new(p).exists()
}

/// Really gone: Windows says it isn't there, on a drive that is. "No access" doesn't count.
pub fn gone(p: &str) -> bool {
    p.get(..3).is_some_and(exists) && matches!(Path::new(p).try_exists(), Ok(false))
}

/// How long Defender may take to act on what it found. It waits about 25 seconds by itself.
pub const DEFENDER_ACTS_WITHIN: std::time::Duration = std::time::Duration::from_secs(75);

/// Symlinks and junctions: things that lead somewhere else. OneDrive's online-only files are not links.
pub fn is_link(p: &Path) -> bool {
    p.symlink_metadata().is_ok_and(|m| m.file_type().is_symlink())
}

pub fn hard_links(p: &Path) -> io::Result<u64> {
    let f = OpenOptions::new().access_mode(FILE_READ_ATTRIBUTES.0).open(p)?;
    let mut i = BY_HANDLE_FILE_INFORMATION::default();
    unsafe { GetFileInformationByHandle(HANDLE(f.as_raw_handle()), &mut i)? };
    Ok(i.nNumberOfLinks as u64)
}

pub fn rename(a: &Path, b: &Path) -> io::Result<()> {
    std::fs::rename(a, b)
}

/// Open for reading; nobody can change, rename or delete it until this is closed.
pub fn open_locked(p: &Path) -> io::Result<std::fs::File> {
    OpenOptions::new().read(true).share_mode(FILE_SHARE_READ.0).open(p)
}

fn sid_text(sid: PSID) -> Result<String> {
    unsafe {
        let mut s = PWSTR::null();
        ConvertSidToStringSidW(sid, &mut s)?;
        let t = s.to_string();
        LocalFree(Some(HLOCAL(s.0 as _)));
        Ok(t?)
    }
}

/// True when only Administrators and SYSTEM can change the folder (or its permissions) and nothing is inherited.
pub fn acl_locked(p: &Path) -> io::Result<bool> {
    unsafe { acl_check(p) }.map_err(io::Error::other)
}

unsafe fn acl_check(p: &Path) -> Result<bool> {
    const WRITE: u32 = FILE_WRITE_DATA.0 | FILE_APPEND_DATA.0 | FILE_WRITE_EA.0 | FILE_DELETE_CHILD.0
        | FILE_WRITE_ATTRIBUTES.0 | DELETE.0 | WRITE_DAC.0 | WRITE_OWNER.0 | GENERIC_ALL.0 | GENERIC_WRITE.0;
    let admin = |sid| sid_text(sid).map(|s| s == "S-1-5-32-544" || s == "S-1-5-18");
    let (mut owner, mut dacl, mut sd) = (PSID::default(), std::ptr::null_mut::<ACL>(), PSECURITY_DESCRIPTOR::default());
    GetNamedSecurityInfoW(&HSTRING::from(p), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        Some(&mut owner), None, Some(&mut dacl), None, &mut sd).ok()?;
    struct Free(PSECURITY_DESCRIPTOR);
    impl Drop for Free {
        fn drop(&mut self) {
            unsafe { LocalFree(Some(HLOCAL(self.0 .0))) };
        }
    }
    let _free = Free(sd);
    let (mut control, mut rev) = (0u16, 0u32);
    GetSecurityDescriptorControl(sd, &mut control, &mut rev)?;
    // no list at all lets everyone in
    if control & SE_DACL_PROTECTED.0 == 0 || dacl.is_null() || !admin(owner)? {
        return Ok(false);
    }
    for i in 0..(*dacl).AceCount as u32 {
        let mut ace = std::ptr::null_mut();
        GetAce(dacl, i, &mut ace)?;
        let entry = &*(ace as *const ACCESS_ALLOWED_ACE);
        match entry.Header.AceType {
            1 | 2 | 3 | 6 | 10 | 12 | 13 | 17 => {} // deny, audit, label: these grant nothing
            0 | 9 => {
                let sid = PSID(&entry.SidStart as *const u32 as _);
                if entry.Mask & WRITE != 0 && !admin(sid)? {
                    return Ok(false);
                }
            }
            _ => return Ok(false), // unusual kind: don't guess
        }
    }
    Ok(true)
}

/// Drives with a disk in them. Network drives and DVDs are listed without a size, so a dead share can't stall this.
pub fn drives() -> Vec<Drive> {
    static QUIET: Once = Once::new();
    QUIET.call_once(|| unsafe {
        SetErrorMode(SEM_FAILCRITICALERRORS); // no "insert a disk" box for empty card readers
    });
    let bits = unsafe { GetLogicalDrives() };
    (0..26u8)
        .filter(|i| bits & (1 << i) != 0)
        .filter_map(|i| {
            let letter = (b'A' + i) as char;
            let root = HSTRING::from(format!("{letter}:\\"));
            let kind = match unsafe { GetDriveTypeW(&root) } {
                3 => DriveKind::Fixed,
                2 => DriveKind::Removable,
                _ => return Some(Drive { letter, kind: DriveKind::Other, used: 0, total: 0, free: 0 }),
            };
            let (mut total, mut free) = (0, 0);
            unsafe { GetDiskFreeSpaceExW(&root, None, Some(&mut total), Some(&mut free)) }.ok()?;
            Some(Drive { letter, kind, used: total.saturating_sub(free), total, free })
        })
        .collect()
}

// ---------------------------------------------------------------- processes
fn list() -> Vec<(u32, String)> {
    let mut out = vec![];
    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0).map(Owned) else { return out };
        let mut e = PROCESSENTRY32W { dwSize: size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
        let mut more = Process32FirstW(snap.0, &mut e);
        while more.is_ok() {
            if e.th32ProcessID != 0 {
                out.push((e.th32ProcessID, from_wide(&e.szExeFile)));
            }
            more = Process32NextW(snap.0, &mut e);
        }
    }
    out
}

fn open(pid: u32, rights: PROCESS_ACCESS_RIGHTS) -> Option<Owned> {
    unsafe { OpenProcess(rights, false, pid) }.ok().map(Owned)
}

fn exe_of(pid: u32) -> Option<String> {
    let h = open(pid, PROCESS_QUERY_LIMITED_INFORMATION)?;
    let mut buf = vec![0u16; 32768];
    let mut n = buf.len() as u32;
    unsafe { QueryFullProcessImageNameW(h.0, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut n) }.ok()?;
    Some(String::from_utf16_lossy(&buf[..n as usize]))
}

pub fn processes() -> Vec<Proc> {
    list().into_iter().map(|(pid, name)| Proc { pid, name, exe: exe_of(pid) }).collect()
}

fn ticks(t: FILETIME) -> u64 {
    (t.dwHighDateTime as u64) << 32 | t.dwLowDateTime as u64
}

/// (started, CPU time used), in 100 ns steps
fn times(h: HANDLE) -> Option<(u64, u64)> {
    let mut t = [FILETIME::default(); 4];
    let [start, exit, kernel, user] = &mut t;
    unsafe { GetProcessTimes(h, start, exit, kernel, user) }.ok()?;
    Some((ticks(t[0]), ticks(t[2]) + ticks(t[3])))
}

pub fn sample_processes(gap: Duration) -> Vec<ProcSample> {
    let before: Vec<_> = list()
        .into_iter()
        .filter_map(|(pid, name)| {
            let h = open(pid, PROCESS_QUERY_LIMITED_INFORMATION)?;
            let cpu = times(h.0)?.1;
            Some((name, h, cpu))
        })
        .collect();
    let start = Instant::now();
    std::thread::sleep(gap);
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get()) as f64;
    let whole = start.elapsed().as_secs_f64() * 1e7 * cores;
    before
        .into_iter()
        .filter_map(|(name, h, cpu)| {
            let mut code = 0;
            unsafe { GetExitCodeProcess(h.0, &mut code) }.ok()?;
            if code != STILL_ACTIVE.0 as u32 {
                return None;
            }
            let used = times(h.0)?.1.saturating_sub(cpu) as f64;
            let mut m = PROCESS_MEMORY_COUNTERS::default();
            let mem = unsafe { K32GetProcessMemoryInfo(h.0, &mut m, size_of_val(&m) as u32) }.as_bool();
            Some(ProcSample { name, cpu: used / whole * 100.0, mem: if mem { m.WorkingSetSize as u64 } else { 0 } })
        })
        .collect()
}

/// Seconds since 1970, or nothing if it isn't running.
pub fn process_started(pid: u32) -> Option<f64> {
    let h = open(pid, PROCESS_QUERY_LIMITED_INFORMATION)?;
    let mut code = 0;
    unsafe { GetExitCodeProcess(h.0, &mut code) }.ok()?;
    (code == STILL_ACTIVE.0 as u32).then_some(())?;
    Some(times(h.0)?.0 as f64 / 1e7 - 11_644_473_600.0)
}

pub fn process_read_bytes(pid: u32) -> Option<u64> {
    let h = open(pid, PROCESS_QUERY_LIMITED_INFORMATION)?;
    let mut c = IO_COUNTERS::default();
    unsafe { GetProcessIoCounters(h.0, &mut c) }.ok()?;
    Some(c.ReadTransferCount)
}

pub fn kill(pid: u32) -> bool {
    open(pid, PROCESS_TERMINATE).is_some_and(|h| unsafe { TerminateProcess(h.0, 1) }.is_ok())
}

pub fn memory() -> Memory {
    let mut m = MEMORYSTATUSEX { dwLength: size_of::<MEMORYSTATUSEX>() as u32, ..Default::default() };
    let _ = unsafe { GlobalMemoryStatusEx(&mut m) };
    Memory { total: m.ullTotalPhys, percent: m.dwMemoryLoad as f64 }
}

pub fn uptime() -> Duration {
    Duration::from_millis(unsafe { GetTickCount64() })
}

pub fn is_admin() -> bool {
    unsafe { IsUserAnAdmin() }.as_bool()
}

pub fn service_running(name: &str) -> bool {
    struct Closed(SC_HANDLE);
    impl Drop for Closed {
        fn drop(&mut self) {
            let _ = unsafe { CloseServiceHandle(self.0) };
        }
    }
    let ask = || -> windows::core::Result<bool> {
        unsafe {
            let m = Closed(OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT)?);
            let s = Closed(OpenServiceW(m.0, &HSTRING::from(name), SERVICE_QUERY_STATUS)?);
            let mut st = SERVICE_STATUS::default();
            QueryServiceStatus(s.0, &mut st)?;
            Ok(st.dwCurrentState == SERVICE_RUNNING)
        }
    };
    ask().unwrap_or(false)
}

// ---------------------------------------------------------------- VPNs set up in Windows
/// Call `f` with a big enough buffer. `f` gets (buffer, its size in bytes, how many it filled in).
fn ras_list<T: Default + Copy>(size: impl Fn(&mut T), f: impl Fn(*mut T, &mut u32, &mut u32) -> u32) -> Vec<T> {
    let mut n = 8usize;
    for _ in 0..4 {
        let mut v = vec![T::default(); n];
        size(&mut v[0]);
        let (mut bytes, mut count) = ((n * size_of::<T>()) as u32, 0);
        match f(v.as_mut_ptr(), &mut bytes, &mut count) {
            0 => {
                v.truncate(count as usize);
                return v;
            }
            ERROR_BUFFER_TOO_SMALL => n = bytes as usize / size_of::<T>() + 2,
            _ => return vec![],
        }
    }
    vec![]
}

const ERROR_BUFFER_TOO_SMALL: u32 = 603; // RAS has its own number for this

pub fn vpn_connections() -> Vec<RasVpn> {
    let entries = ras_list::<RASENTRYNAMEW>(
        |e| e.dwSize = size_of::<RASENTRYNAMEW>() as u32,
        |p, b, n| unsafe { RasEnumEntriesW(PCWSTR::null(), PCWSTR::null(), Some(p), b, n) },
    );
    let up: Vec<String> = ras_list::<RASCONNW>(
        |c| c.dwSize = size_of::<RASCONNW>() as u32,
        |p, b, n| unsafe { RasEnumConnectionsW(Some(p), b, n) },
    )
    .iter()
    .filter(|c| {
        let mut s = RASCONNSTATUSW { dwSize: size_of::<RASCONNSTATUSW>() as u32, ..Default::default() };
        unsafe { RasGetConnectStatusW(c.hrasconn, &mut s) == 0 && s.rasconnstate == RASCS_Connected }
    })
    .map(|c| from_wide(&{ c.szEntryName }))
    .collect();
    entries
        .iter()
        .filter_map(|e| {
            let mut size = 0;
            unsafe {
                RasGetEntryPropertiesW(PCWSTR(e.szPhonebookPath.as_ptr()), PCWSTR(e.szEntryName.as_ptr()), None, &mut size, None, None)
            };
            let mut buf = vec![0u64; (size as usize).max(size_of::<RASENTRYW>()) / 8 + 1];
            size = (buf.len() * 8) as u32;
            let r = buf.as_mut_ptr() as *mut RASENTRYW;
            let ok = unsafe {
                (*r).dwSize = size_of::<RASENTRYW>() as u32;
                RasGetEntryPropertiesW(PCWSTR(e.szPhonebookPath.as_ptr()), PCWSTR(e.szEntryName.as_ptr()), Some(r), &mut size, None, None)
            } == 0;
            let (kind, server) = unsafe { ((*r).dwType, (*r).szLocalPhoneNumber) };
            let name = from_wide(&e.szEntryName);
            (ok && kind == RASET_Vpn).then(|| RasVpn { connected: up.contains(&name), server: from_wide(&server), name })
        })
        .collect()
}

// ---------------------------------------------------------------- misc
/// The proxy from Windows' Internet settings, as a URL.
pub fn system_proxy() -> Option<String> {
    const KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    if reg_get(Hive::HKCU, KEY, "ProxyEnable")?.as_u64()? == 0 {
        return None;
    }
    let all = reg_get(Hive::HKCU, KEY, "ProxyServer")?.to_string();
    // "host:port", or "http=host:port;https=host:port"
    let server = if all.contains('=') { all.split(';').find_map(|p| p.trim().strip_prefix("https="))? } else { all.trim() };
    let server = server.trim_start_matches("http://").trim_start_matches("https://");
    (!server.is_empty()).then(|| format!("http://{server}"))
}

pub fn refresh_icons() {
    unsafe { SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, None, None) };
}

// ---------------------------------------------------------------- cleaner
/// `\\?\C:\...`, so long paths work in every call.
fn long(p: &Path) -> HSTRING {
    let s = p.as_os_str();
    match s.as_encoded_bytes() {
        [_, b':', b'\\', ..] => {
            let mut v = std::ffi::OsString::from(r"\\?\");
            v.push(s);
            HSTRING::from(v.as_os_str())
        }
        _ => HSTRING::from(s),
    }
}

pub fn stored(m: &std::fs::Metadata) -> Stored {
    use std::os::windows::fs::MetadataExt;
    let a = m.file_attributes();
    let online = FILE_ATTRIBUTE_OFFLINE.0 | FILE_ATTRIBUTE_RECALL_ON_OPEN.0 | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS.0;
    Stored { online: a & online != 0, encrypted: a & FILE_ATTRIBUTE_ENCRYPTED.0 != 0 }
}

/// A link that programs follow without noticing. Needs admin.
pub fn make_link(target: &Path, at: &Path, dir: bool) -> io::Result<()> {
    if dir {
        std::os::windows::fs::symlink_dir(target, at)
    } else {
        std::os::windows::fs::symlink_file(target, at)
    }
}

/// While this is open, nobody can rename or delete the folder, or any folder above it.
pub fn hold_dir(p: &Path) -> io::Result<std::fs::File> {
    OpenOptions::new()
        .access_mode(FILE_LIST_DIRECTORY.0)
        .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(p)
}

/// "NTFS", "exFAT", ...
pub fn file_system(root: &str) -> Option<String> {
    let mut name = [0u16; 64];
    unsafe { GetVolumeInformationW(&HSTRING::from(root), None, None, None, None, Some(&mut name)) }.ok()?;
    Some(from_wide(&name))
}

/// Copy one new file with everything attached to it. `more` hears how many bytes are done; false stops the copy.
pub fn copy_file(from: &Path, to: &Path, more: &mut dyn FnMut(u64) -> bool) -> io::Result<()> {
    unsafe extern "system" fn tick(_: i64, done: i64, _: i64, _: i64, _: u32, _: LPPROGRESS_ROUTINE_CALLBACK_REASON,
        _: HANDLE, _: HANDLE, data: *const core::ffi::c_void) -> COPYPROGRESSROUTINE_PROGRESS {
        let f = &mut *(data as *mut &mut dyn FnMut(u64) -> bool);
        let go = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(done as u64))).unwrap_or(false);
        if go { PROGRESS_CONTINUE } else { PROGRESS_CANCEL }
    }
    let mut more = more;
    let data = &mut more as *mut &mut dyn FnMut(u64) -> bool;
    unsafe { CopyFileExW(&long(from), &long(to), Some(tick), Some(data as _), None, COPY_FILE_FAIL_IF_EXISTS) }?;
    Ok(())
}

/// Write everything Windows still holds in memory for this drive to the disk.
pub fn flush_drive(p: &Path) -> io::Result<()> {
    let s = p.to_string_lossy();
    let letter = s.strip_prefix(r"\\?\").unwrap_or(&s).chars().next().unwrap_or('?');
    OpenOptions::new()
        .write(true)
        .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0)
        .open(format!(r"\\.\{letter}:"))?
        .sync_all()
}

/// Give `to` the permissions, owner and folder attributes of `from`. `top`: the first folder of a copy. Its parent is
/// a different one, so what it inherited is written into it instead.
pub fn copy_security(from: &Path, to: &Path, top: bool) -> io::Result<()> {
    unsafe { security(from, to, top) }.map_err(io::Error::other)
}

unsafe fn security(from: &Path, to: &Path, top: bool) -> Result<()> {
    const INHERITED: u8 = 0x10;
    let (from, to) = (long(from), long(to));
    let (mut owner, mut dacl, mut sd) = (PSID::default(), std::ptr::null_mut::<ACL>(), PSECURITY_DESCRIPTOR::default());
    GetNamedSecurityInfoW(&from, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, Some(&mut owner),
        None, Some(&mut dacl), None, &mut sd).ok()?;
    struct Free(PSECURITY_DESCRIPTOR);
    impl Drop for Free {
        fn drop(&mut self) {
            unsafe { LocalFree(Some(HLOCAL(self.0 .0))) };
        }
    }
    let _free = Free(sd);
    if dacl.is_null() {
        return Err(anyhow!("it has no permissions set"));
    }
    let (mut control, mut rev) = (0u16, 0u32);
    GetSecurityDescriptorControl(sd, &mut control, &mut rev)?;
    let own_list = top || control & SE_DACL_PROTECTED.0 != 0;
    let mut special = own_list;
    for i in 0..(*dacl).AceCount as u32 {
        let mut ace = std::ptr::null_mut();
        GetAce(dacl, i, &mut ace)?;
        let head = &mut *(ace as *mut ACE_HEADER);
        special |= head.AceFlags & INHERITED == 0;
        if own_list {
            head.AceFlags &= !INHERITED;
        }
    }
    // The owner first: it takes rights the new list may not give us. One we may not hand files to stays Administrators.
    let _ = SetNamedSecurityInfoW(&to, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, Some(owner), None, None, None);
    if special {
        let what = DACL_SECURITY_INFORMATION | if own_list { PROTECTED_DACL_SECURITY_INFORMATION } else { UNPROTECTED_DACL_SECURITY_INFORMATION };
        SetNamedSecurityInfoW(&to, SE_FILE_OBJECT, what, None, None, Some(dacl), None).ok()?;
    }
    let attrs = GetFileAttributesW(&from);
    if attrs != INVALID_FILE_ATTRIBUTES && attrs & FILE_ATTRIBUTE_DIRECTORY.0 != 0 {
        let keep = attrs & (FILE_ATTRIBUTE_READONLY.0 | FILE_ATTRIBUTE_HIDDEN.0 | FILE_ATTRIBUTE_SYSTEM.0
            | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED.0);
        if keep != 0 {
            SetFileAttributesW(&to, FILE_FLAGS_AND_ATTRIBUTES(keep))?;
        }
    }
    Ok(())
}

/// What the Recycle Bin of this drive holds and may hold. `None`: it's switched off or there is none.
pub fn recycle_bin(root: &str) -> Option<Bin> {
    let h = HSTRING::from(root);
    let mut info = SHQUERYRBINFO { cbSize: size_of::<SHQUERYRBINFO>() as u32, ..Default::default() };
    unsafe { SHQueryRecycleBinW(&h, &mut info) }.ok()?;
    let mut buf = [0u16; 64];
    unsafe { GetVolumeNameForVolumeMountPointW(&h, &mut buf) }.ok()?;
    let name = from_wide(&buf); // \\?\Volume{guid}\
    let guid = &name[name.find('{')?..=name.find('}')?];
    let key = format!(r"Software\Microsoft\Windows\CurrentVersion\Explorer\BitBucket\Volume\{guid}");
    let number = |n| reg_get(Hive::HKCU, &key, n).and_then(|v| v.as_u64());
    if number("NukeOnDelete") == Some(1) {
        return None;
    }
    let mut total = 0;
    unsafe { GetDiskFreeSpaceExW(&h, None, Some(&mut total), None) }.ok()?;
    // not set up yet: Windows' own default is a little over 5%
    let limit = number("MaxCapacity").map_or(total / 20, |mb| mb << 20);
    Some(Bin { used: info.i64Size.max(0) as u64, limit })
}

/// Hears about each step of a delete, and stops it when Windows would delete for good.
#[windows_core::implement(IFileOperationProgressSink)]
struct OnlyRecycle {
    kept: Arc<Mutex<bool>>,
}

#[allow(non_snake_case)]
impl IFileOperationProgressSink_Impl for OnlyRecycle_Impl {
    fn PreDeleteItem(&self, flags: u32, _: windows_core::Ref<IShellItem>) -> windows_core::Result<()> {
        const TSF_DELETE_RECYCLE_IF_POSSIBLE: u32 = 0x80; // missing when it can't be recycled
        if flags & TSF_DELETE_RECYCLE_IF_POSSIBLE == 0 { Err(E_ABORT.into()) } else { Ok(()) }
    }
    fn PostDeleteItem(&self, _: u32, _: windows_core::Ref<IShellItem>, hr: windows_core::HRESULT,
        new: windows_core::Ref<IShellItem>) -> windows_core::Result<()> {
        *lock(&self.kept) = hr.is_ok() && new.is_some();
        Ok(())
    }
    fn StartOperations(&self) -> windows_core::Result<()> { Ok(()) }
    fn FinishOperations(&self, _: windows_core::HRESULT) -> windows_core::Result<()> { Ok(()) }
    fn PreRenameItem(&self, _: u32, _: windows_core::Ref<IShellItem>, _: &PCWSTR) -> windows_core::Result<()> { Ok(()) }
    fn PostRenameItem(&self, _: u32, _: windows_core::Ref<IShellItem>, _: &PCWSTR, _: windows_core::HRESULT,
        _: windows_core::Ref<IShellItem>) -> windows_core::Result<()> { Ok(()) }
    fn PreMoveItem(&self, _: u32, _: windows_core::Ref<IShellItem>, _: windows_core::Ref<IShellItem>, _: &PCWSTR)
        -> windows_core::Result<()> { Ok(()) }
    fn PostMoveItem(&self, _: u32, _: windows_core::Ref<IShellItem>, _: windows_core::Ref<IShellItem>, _: &PCWSTR,
        _: windows_core::HRESULT, _: windows_core::Ref<IShellItem>) -> windows_core::Result<()> { Ok(()) }
    fn PreCopyItem(&self, _: u32, _: windows_core::Ref<IShellItem>, _: windows_core::Ref<IShellItem>, _: &PCWSTR)
        -> windows_core::Result<()> { Ok(()) }
    fn PostCopyItem(&self, _: u32, _: windows_core::Ref<IShellItem>, _: windows_core::Ref<IShellItem>, _: &PCWSTR,
        _: windows_core::HRESULT, _: windows_core::Ref<IShellItem>) -> windows_core::Result<()> { Ok(()) }
    fn PreNewItem(&self, _: u32, _: windows_core::Ref<IShellItem>, _: &PCWSTR) -> windows_core::Result<()> { Ok(()) }
    fn PostNewItem(&self, _: u32, _: windows_core::Ref<IShellItem>, _: &PCWSTR, _: &PCWSTR, _: u32,
        _: windows_core::HRESULT, _: windows_core::Ref<IShellItem>) -> windows_core::Result<()> { Ok(()) }
    fn UpdateProgress(&self, _: u32, _: u32) -> windows_core::Result<()> { Ok(()) }
    fn ResetTimer(&self) -> windows_core::Result<()> { Ok(()) }
    fn PauseTimer(&self) -> windows_core::Result<()> { Ok(()) }
    fn ResumeTimer(&self) -> windows_core::Result<()> { Ok(()) }
}

/// To the Recycle Bin, or not at all.
pub fn recycle(p: &Path) -> Result<()> {
    let name = HSTRING::from(p);
    com_within(COINIT_APARTMENTTHREADED, Duration::from_secs(1800), move || unsafe {
        let kept = Arc::new(Mutex::new(false));
        let op: IFileOperation = CoCreateInstance(&FileOperation, None, CLSCTX_ALL)?;
        op.SetOperationFlags(FOF_NO_UI | FOF_ALLOWUNDO | FOFX_RECYCLEONDELETE | FOFX_EARLYFAILURE)?;
        let item: IShellItem = SHCreateItemFromParsingName(&name, None)?;
        let sink: IFileOperationProgressSink = OnlyRecycle { kept: kept.clone() }.into();
        op.DeleteItem(&item, &sink)?;
        op.PerformOperations()?;
        if op.GetAnyOperationsAborted()?.as_bool() || !*lock(&kept) {
            return Err(anyhow!("Windows couldn't put it in the Recycle Bin. A program may be using it."));
        }
        Ok(())
    })
}

/// A new folder that only admins can change, protected from the moment it exists. Others can open the folder itself,
/// but what's put inside is closed to them unless it says otherwise.
pub fn create_admin_dir(p: &Path) -> io::Result<()> {
    let rules = windows::core::w!("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200a9;;;BU)");
    unsafe {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        ConvertStringSecurityDescriptorToSecurityDescriptorW(rules, SDDL_REVISION_1, &mut sd, None)?;
        let how = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd.0, bInheritHandle: false.into() };
        let r = CreateDirectoryW(&long(p), Some(&how));
        LocalFree(Some(HLOCAL(sd.0)));
        Ok(r?)
    }
}
