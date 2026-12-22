//! Before the window: safe surroundings, one copy at a time, the data folder.
use crate::{desktop, shell};
use pcshield_engine::util::log;
use pcshield_engine::{install, paths, scanner, win};
use std::path::PathBuf;
use std::time::Duration;

pub struct Mode {
    /// Started with Windows: stay in the tray until opened.
    pub hidden: bool,
    pub debug: bool,
    pub selftest: Option<PathBuf>,
}

/// PC Shield runs as admin, but its environment comes from the user's session, where any program can plant variables
/// that make PowerShell, .NET or the web view load that program's code. Clear those, for us and all we start.
fn clean_environment() {
    let p = paths::get();
    let bad = ["COR_", "CORECLR_", "COMPLUS_", "DOTNET_", "WEBVIEW2_"];
    let names: Vec<String> = std::env::vars_os().map(|(k, _)| k.to_string_lossy().into_owned()).collect();
    for k in names {
        let up = k.to_uppercase();
        if up == "PSMODULEPATH" || bad.iter().any(|b| up.starts_with(b)) {
            std::env::remove_var(&k);
        }
    }
    for (k, v) in [
        ("SystemRoot", p.windows.clone()),
        ("windir", p.windows.clone()),
        ("ComSpec", format!("{}\\cmd.exe", p.system32)),
        ("ProgramData", p.program_data.clone()),
        ("ProgramFiles", p.program_files.clone()),
        ("ProgramFiles(x86)", p.program_files_x86.clone()),
    ] {
        if !v.is_empty() {
            std::env::set_var(k, v);
        }
    }
    let path = std::env::var("PATH").unwrap_or_default();
    std::env::set_var("PATH", format!("{0};{1};{0}\\Wbem;{0}\\WindowsPowerShell\\v1.0;{path}", p.system32, p.windows));
}

/// Before anything reads reports or settings: make the data folder admin-only, bring over 1.2's data, and put
/// Defender back if a scan was interrupted.
fn prepare_data() {
    if win::is_admin() {
        if let Err(e) = install::secure_data_dir() {
            log(format!("securing the data folder: {e}"));
        } else if let Err(e) = install::migrate_old_data() {
            log(format!("moving 1.2's data: {e:#}"));
        }
    }
    scanner::recover();
}

pub fn run() {
    desktop::system_dlls_only();
    clean_environment();
    std::panic::set_hook(Box::new(|p| log(format!("unexpected error: {p}"))));
    install::pin_exe();

    let args: Vec<String> = std::env::args().skip(1).collect();
    let has = |a: &str| args.iter().any(|x| x == a);
    let after = |a: &str| args.iter().position(|x| x == a).map(|i| args.get(i + 1).cloned().unwrap_or_default());

    if let Some(kind) = after("--scan") {
        prepare_data();
        if let Err(e) = scanner::headless_scan(&kind) {
            log(format!("scheduled scan failed: {e:#}")); // nobody is looking at 3 am: no message box
        }
        return;
    }
    let mode = Mode { hidden: has("--startup"), debug: has("--debug"), selftest: after("--selftest").map(PathBuf::from) };
    // After an update the old copy is still closing. It may be stopping a scan, so give it time.
    let wait = Duration::from_secs(if has("--after-update") { 60 } else { 0 });
    let Some(one) = desktop::OnlyCopy::claim(wait) else {
        if !mode.hidden {
            desktop::show_other_copy();
        }
        return;
    };
    prepare_data();
    std::thread::spawn(install::startup_maintenance);
    if let Err(e) = shell::open(mode, one) {
        log(format!("window failed to start: {e}"));
        desktop::error_box(&format!(
            "PC Shield couldn't open its window.\n\nInstall the Microsoft Edge WebView2 Runtime (free, from microsoft.com) \
             and try again.\n\nDetails were saved to {}",
            paths::get().log().display()
        ));
    }
}
