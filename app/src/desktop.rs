//! Window things Tauri has no call for.
use pcshield_engine::themes::Theme;
use pcshield_engine::util::log;
use pcshield_engine::win::{self, Hive};
use pcshield_engine::{install, paths, themes};
use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use windows::core::{w, BOOL, HSTRING, PCWSTR};
use windows::Win32::Foundation::*;
use windows::Win32::Graphics::Dwm::{DwmSetWindowAttribute, DWMWINDOWATTRIBUTE};
use windows::Win32::System::LibraryLoader::{SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_SYSTEM32};
use windows::Win32::System::Threading::*;
use windows::Win32::UI::Shell::{Shell_NotifyIconW, NIF_INFO, NIIF_NONE, NIM_MODIFY, NOTIFYICONDATAW};
use windows::Win32::UI::WindowsAndMessaging::*;

pub const TITLE: &str = "PC Shield";
pub const CLASS: &str = "PCShieldWindow";
const SHOW_EVENT: PCWSTR = w!("Local\\PCShieldShow");

/// DLLs loaded later also come from System32 only, never from the exe's own folder.
pub fn system_dlls_only() {
    let _ = unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) };
}

pub fn error_box(text: &str) {
    unsafe { MessageBoxW(None, &HSTRING::from(text), &HSTRING::from(TITLE), MB_ICONERROR | MB_SETFOREGROUND) };
}

pub fn shutting_down() -> bool {
    unsafe { GetSystemMetrics(SM_SHUTTINGDOWN) != 0 }
}

/// Folder of the WebView2 runtime installed for the whole PC, where only admins can change it.
pub fn webview_runtime() -> Option<PathBuf> {
    let key = r"SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\ClientState\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}";
    let registered = win::reg_get(Hive::HKLM, key, "EBWebView").and_then(|v| v.as_str().map(PathBuf::from));
    let version = |p: &PathBuf| install::version_parts(&p.file_name()?.to_string_lossy());
    let mut found: Vec<PathBuf> = std::fs::read_dir(format!("{}\\Microsoft\\EdgeWebView\\Application", paths::get().program_files_x86))
        .into_iter().flatten().flatten().map(|e| e.path()).filter(|p| version(p).is_some()).collect();
    found.sort_by_key(version);
    registered.into_iter().chain(found.into_iter().rev()).find(|p| p.join("msedgewebview2.exe").is_file())
}

// ---------------------------------------------------------------- one copy at a time
/// Held for as long as this copy runs. Same name as the Python version used, so the two never run together.
pub struct OnlyCopy {
    _mutex: isize,
    show: isize,
}

impl OnlyCopy {
    pub fn claim(wait: Duration) -> Option<OnlyCopy> {
        let end = Instant::now() + wait;
        unsafe {
            loop {
                let m = CreateMutexW(None, false, w!("Local\\PCShieldApp")).ok()?;
                if GetLastError() != ERROR_ALREADY_EXISTS {
                    let show = CreateEventW(None, false, false, SHOW_EVENT).map(|h| h.0 as isize).unwrap_or(0);
                    return Some(OnlyCopy { _mutex: m.0 as isize, show });
                }
                let _ = CloseHandle(m);
                if Instant::now() >= end {
                    return None;
                }
                std::thread::sleep(Duration::from_millis(300));
            }
        }
    }

    /// Runs `f` each time someone starts PC Shield again.
    pub fn on_show(self, f: impl Fn() + Send + 'static) {
        std::thread::spawn(move || {
            while self.show != 0 && unsafe { WaitForSingleObject(HANDLE(self.show as *mut c_void), INFINITE) } == WAIT_OBJECT_0 {
                f();
            }
        });
    }
}

/// PC Shield is already open: have it show itself.
pub fn show_other_copy() {
    unsafe {
        let _ = AllowSetForegroundWindow(ASFW_ANY);
        match OpenEventW(EVENT_MODIFY_STATE, false, SHOW_EVENT) {
            Ok(e) => {
                let _ = SetEvent(e);
                let _ = CloseHandle(e);
            }
            // no such event: it's the Python version
            Err(_) => find_python_window().into_iter().for_each(bring_to_front),
        }
    }
}

fn find_python_window() -> Option<HWND> {
    unsafe extern "system" fn each(h: HWND, out: LPARAM) -> BOOL {
        let mut buf = [0u16; 256];
        let n = GetWindowTextW(h, &mut buf);
        if String::from_utf16_lossy(&buf[..n.max(0) as usize]) == TITLE {
            let n = GetClassNameW(h, &mut buf);
            if String::from_utf16_lossy(&buf[..n.max(0) as usize]).starts_with("WindowsForms") {
                *(out.0 as *mut Option<HWND>) = Some(h);
                return false.into();
            }
        }
        true.into()
    }
    let mut found: Option<HWND> = None;
    let _ = unsafe { EnumWindows(Some(each), LPARAM(&mut found as *mut _ as isize)) };
    found
}

/// Show, un-minimize and focus. Works even when Task Scheduler started us (the no-prompt shortcut), which Windows
/// otherwise doesn't let take the focus.
pub fn bring_to_front(h: HWND) {
    unsafe {
        let _ = ShowWindow(h, SW_SHOW);
        if IsIconic(h).as_bool() {
            let _ = ShowWindow(h, SW_RESTORE);
        }
        let front = GetForegroundWindow();
        let thread = if front.is_invalid() { 0 } else { GetWindowThreadProcessId(front, None) };
        let me = GetCurrentThreadId();
        let joined = thread != 0 && thread != me && AttachThreadInput(me, thread, true).as_bool();
        let _ = BringWindowToTop(h);
        let _ = SetForegroundWindow(h);
        if joined {
            let _ = AttachThreadInput(me, thread, false);
        }
    }
}

// ---------------------------------------------------------------- looks
/// Title bar and icon in the theme's color. Windows 11 paints any color; Windows 10 gets a dark bar.
pub fn apply_theme(h: HWND, t: &Theme) {
    let color = |rgb: u32| (rgb & 0xFF) << 16 | rgb & 0xFF00 | rgb >> 16; // Windows wants blue first
    unsafe {
        let put = |attr: i32, v: u32| DwmSetWindowAttribute(h, DWMWINDOWATTRIBUTE(attr), &v as *const u32 as _, 4).is_ok();
        if !put(20, 1) {
            put(19, 1); // dark mode's number on Windows 10 before 2004
        }
        put(38, 1); // no Mica: our exact color
        put(35, color(t.caption));
        put(36, color(t.caption_text));
        put(34, color(t.caption)); // no light outline
        // repaint the frame now; Windows 10 otherwise waits for a focus change
        let _ = SetWindowPos(h, None, 0, 0, 0, 0, SWP_NOSIZE | SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
        match themes::icon_file(t) {
            Ok(f) => {
                let f = HSTRING::from(f.as_os_str());
                for (which, size) in [(ICON_BIG, 256), (ICON_SMALL, 32)] {
                    if let Ok(i) = LoadImageW(None, &f, IMAGE_ICON, size, size, LR_LOADFROMFILE) {
                        let old = SendMessageW(h, WM_SETICON, Some(WPARAM(which as usize)), Some(LPARAM(i.0 as isize)));
                        if old.0 != 0 && old.0 != i.0 as isize {
                            let _ = DestroyIcon(HICON(old.0 as *mut c_void));
                        }
                    }
                }
            }
            Err(e) => log(format!("window icon: {e}")),
        }
    }
}

/// Bubble from the tray icon that owns `h`.
pub fn balloon(h: HWND, text: &str) {
    fn fill<const N: usize>(to: &mut [u16; N], s: &str) {
        for (to, c) in to[..N - 1].iter_mut().zip(std::ffi::OsStr::new(s).encode_wide()) {
            *to = c;
        }
    }
    let mut n = NOTIFYICONDATAW { cbSize: size_of::<NOTIFYICONDATAW>() as u32, hWnd: h, uFlags: NIF_INFO, dwInfoFlags: NIIF_NONE, ..Default::default() };
    fill(&mut n.szInfo, text);
    fill(&mut n.szInfoTitle, TITLE);
    // The tray library numbers its icons from the start of the run and keeps the number to itself; ours is the only one.
    let sent = (0..8).any(|id| {
        n.uID = id;
        unsafe { Shell_NotifyIconW(NIM_MODIFY, &n) }.as_bool()
    });
    if !sent {
        log(format!("couldn't show: {text}"));
    }
}

/// When Explorer restarts it asks programs to add their tray icons again. Windows blocks that message for programs
/// running as admin unless they allow it.
pub fn let_tray_icon_come_back() {
    unsafe {
        let msg = RegisterWindowMessageW(w!("TaskbarCreated"));
        let _ = ChangeWindowMessageFilter(msg, MSGFLT_ADD);
    }
}

/// Open a link in the user's normal browser. Started from here it would run as admin; explorer.exe opens it with the
/// user's own rights.
pub fn open_url(url: &str) {
    if let Err(e) = std::process::Command::new(format!("{}\\explorer.exe", paths::get().windows)).arg(url).spawn() {
        log(format!("opening {url}: {e}"));
    }
}

/// The window that opens belongs to the user's own Explorer, without admin rights.
pub fn show_in_folder(path: &str) {
    use std::os::windows::process::CommandExt;
    let arg = format!("/select,\"{path}\"");
    if let Err(e) = std::process::Command::new(format!("{}\\explorer.exe", paths::get().windows)).raw_arg(arg).spawn() {
        log(format!("showing {path}: {e}"));
    }
}
